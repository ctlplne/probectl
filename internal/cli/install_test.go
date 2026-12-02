// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

func TestInstallPlanStagesOneHundredSitesWithoutSecretsOrExtraSensors(t *testing.T) {
	ca, err := crypto.GenerateCA("install-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	caPath := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(caPath, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	p := installPlan{
		Version: "0.7.0", TenantID: "11111111-1111-4111-8111-111111111111",
		ControlURL: "https://control.example:8443", AgentAddress: "control.example:9443",
		ControlCAFile: caPath, Mode: "online",
		Control: installControl{Environment: "existing"},
	}
	for i := range 100 {
		p.Sites = append(p.Sites, installSite{
			Name: fmt.Sprintf("branch-%03d", i), Host: fmt.Sprintf("branch-%03d.example", i), Environment: "linux",
			AgentID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1), Target: "https://checkout.example/health",
		})
	}
	input := filepath.Join(root, "intent.json")
	if err := writeInstallJSON(input, p); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "deployment")
	assets := filepath.Join("..", "..", "deploy", "ansible")
	if err := generateInstallPlan(input, out, assets); err != nil {
		t.Fatal(err)
	}
	for wave, count := range []int{5, 20, 75} {
		data, err := os.ReadFile(filepath.Join(out, fmt.Sprintf("wave-%d.json", wave+1)))
		if err != nil {
			t.Fatal(err)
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
		if err := json.Unmarshal(data, &inv); err != nil {
			t.Fatal(err)
		}
		if len(inv.All.Children.Agents.Hosts) != count {
			t.Fatalf("wave %d has %d sites, want %d", wave+1, len(inv.All.Children.Agents.Hosts), count)
		}
		for name, vars := range inv.All.Children.Agents.Hosts {
			if vars["probectl_agent_type"] != "agent" || vars["probectl_version"] != "0.7.0" || vars["probectl_install_method"] != "package_url" {
				t.Fatalf("%s does not install only the pinned canary agent: %#v", name, vars)
			}
			if !strings.Contains(vars["probectl_enroll_token"].(string), "PROBECTL_ENROLL_TOKEN_DIR") || !strings.Contains(vars["probectl_control_api_token"].(string), "PROBECTL_API_TOKEN") {
				t.Fatalf("%s lost runtime-only credential references", name)
			}
		}
		if strings.Contains(string(data), "pjt_") || strings.Contains(string(data), "Bearer ") {
			t.Fatal("inventory contains a credential")
		}
	}
	if _, err := os.Stat(filepath.Join(out, "roles", "probectl_agents", "tasks", "main.yml")); err != nil {
		t.Fatal("the generated plan is missing its executable Ansible role")
	}
	privateTokens := filepath.Join(root, "private-tokens")
	if err := os.Mkdir(privateTokens, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := applyInstallWave(Config{Tenant: p.TenantID, Token: "fixture"}, out, 2, installWaves(p.Sites), privateTokens, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "previous wave") {
		t.Fatal("the 20-site wave was allowed before the five-site canary passed")
	}
}

func TestInstallPlanStagesPrivateProbeTrustOnlyWhenSelected(t *testing.T) {
	ca, err := crypto.GenerateCA("private-probe", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	caPath := filepath.Join(root, "probe-ca.pem")
	if err := os.WriteFile(caPath, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	p := installPlan{Version: "0.7.0", TenantID: "11111111-1111-4111-8111-111111111111",
		ControlURL: "https://control.example:8443", AgentAddress: "control.example:9443",
		ControlCAFile: caPath, Mode: "online", Control: installControl{Environment: "existing"},
		Sites: []installSite{{Name: "branch", Host: "branch.example", Environment: "linux",
			AgentID: "00000000-0000-4000-8000-000000000001", Target: "https://10.0.0.12/health",
			TargetCAFile: caPath, AllowPrivateTarget: true}}}
	input, out := filepath.Join(root, "intent.json"), filepath.Join(root, "deployment")
	if err := writeInstallJSON(input, p); err != nil {
		t.Fatal(err)
	}
	if err := generateInstallPlan(input, out, filepath.Join("..", "..", "deploy", "ansible")); err != nil {
		t.Fatal(err)
	}
	copyCA, err := os.ReadFile(filepath.Join(out, "probe-ca", "branch.pem"))
	if err != nil || string(copyCA) != string(ca.CertPEM()) {
		t.Fatal("the selected public target CA was not staged into the deployment")
	}
	data, err := os.ReadFile(filepath.Join(out, "wave-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"allow_private_targets": "true"`, `"ca_file": "/etc/probectl/canary-ca/branch.pem"`, `"probectl_probe_ca_dir": "/etc/probectl/canary-ca"`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("private target plan lost %s", want)
		}
	}
}

func TestInstallKubernetesControlVerifiesSignedInputsBeforeHelm(t *testing.T) {
	root := t.TempDir()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			t.Error("control readiness checked the wrong endpoint")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(root, "control-ca.pem"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	chart := filepath.Join(root, "probectl-0.7.0.tgz")
	for _, suffix := range []string{"", ".sig", ".pem"} {
		if err := os.WriteFile(chart+suffix, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	values := filepath.Join(root, "values.yaml")
	if err := os.WriteFile(values, []byte("control:\n  tls:\n    existingSecret: tls\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(root, "commands.log")
	for _, name := range []string{"cosign", "helm"} {
		script := "#!/bin/sh\n[ -z \"${PROBECTL_API_TOKEN:-}\" ] || exit 99\nprintf '%s %s\\n' '" + name + "' \"$*\" >> '" + log + "'\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rootCA, err := crypto.GenerateRootCA("installer-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, err := rootCA.KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	kubectl := "#!/bin/sh\n[ -z \"${PROBECTL_API_TOKEN:-}\" ] || exit 99\nprintf '%s %s\\n' kubectl \"$*\" >> '" + log + "'\nprintf '%s\\n' 'agent CA initialized'\ncat <<'INSTALL_TEST_KEY'\n" + string(rootPEM) + "INSTALL_TEST_KEY\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(kubectl), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PROBECTL_API_TOKEN", "must-not-reach-helm-or-cosign")
	digest := "sha256:" + strings.Repeat("a", 64)
	custodyDir := t.TempDir()
	if err := os.Chmod(custodyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	custody := filepath.Join(custodyDir, "agent-ca-root.pem")
	p := installPlan{Version: "0.7.0", TenantID: "11111111-1111-4111-8111-111111111111", ControlURL: srv.URL,
		Control: installControl{Environment: "kubernetes", Chart: filepath.Base(chart), Values: values, ImageDigest: digest, Namespace: "probectl", Release: "probectl", KubeContext: "kind-install-test", RootKeyOut: custody}}
	if err := applyInstallControl(p, root, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	commands, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cosign verify-blob", "cosign verify ", "helm template", "helm upgrade --install --atomic --wait", "control.agentListener.enabled=false", "control.agentListener.enabled=true", "kubectl --context kind-install-test --namespace probectl exec", "--kube-context kind-install-test", "image.digest=" + digest} {
		if !strings.Contains(string(commands), want) {
			t.Fatalf("Kubernetes deployment skipped %q: %s", want, commands)
		}
	}
	key, err := os.ReadFile(custody)
	if err != nil || string(key) != string(rootPEM) {
		t.Fatal("root key was not captured into operator custody")
	}
	info, err := os.Stat(custody)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("root key custody file is not private")
	}
	if _, err := os.Stat(filepath.Join(root, "control.receipt.json")); err != nil {
		t.Fatal("verified control deployment did not leave a receipt")
	}
	if err := applyInstallControl(p, root, io.Discard, io.Discard); err != nil {
		t.Fatalf("safe Kubernetes repeat run: %v", err)
	}
	again, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(again), "kubectl --context") != 1 || strings.Count(string(again), "control.agentListener.enabled=false") != 1 {
		t.Fatal("repeat control install reinitialized the CA or disabled a live agent listener")
	}
}

func TestInstallExistingAgentCARequiresOperatorRootKeyCustody(t *testing.T) {
	root := t.TempDir()
	keyDir := filepath.Join(root, "private")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kubectl := filepath.Join(root, "kubectl")
	if err := os.WriteFile(kubectl, []byte("#!/bin/sh\nprintf 'agent CA already initialized\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := installPlan{Control: installControl{KubeContext: "kind-test", Namespace: "probectl", Release: "probectl", RootKeyOut: filepath.Join(keyDir, "root.pem")}}
	if err := initInstallAgentCA(kubectl, p); err == nil || !strings.Contains(err.Error(), "custody file is missing") {
		t.Fatalf("existing CA without operator root key was accepted: %v", err)
	}
	if err := os.WriteFile(p.Control.RootKeyOut, []byte("fixture-private-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := initInstallAgentCA(kubectl, p); err != nil {
		t.Fatalf("existing CA with private custody key was rejected: %v", err)
	}
}

func TestInstallMintAndVerifyUseTenantScopeAndFreshMeasurement(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const agentID = "00000000-0000-4000-8000-000000000001"
	site := installSite{Name: "branch", Host: "branch.example", Environment: "linux", AgentID: agentID, Target: "https://target.example/health"}
	started := time.Now().Add(-time.Minute).UTC()
	var mintCalls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Probectl-Tenant") != tenant || r.Header.Get("Authorization") != "Bearer private-operator-token" {
			t.Errorf("request lost tenant or bearer scope: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/v1/agents/enroll-tokens":
			mintCalls++
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["agent_id"] != agentID {
				t.Error("mint lost the exact agent pin")
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"token":"pjt_%s","tenant_id":%q}`, strings.Repeat("a", 64), tenant)
		case "/v1/agents":
			fmt.Fprintf(w, `{"items":[{"id":%q,"status":"online","last_seen_at":%q}]}`, agentID, time.Now().UTC().Format(time.RFC3339Nano))
		case "/v1/results/latest":
			fmt.Fprintf(w, `{"items":[{"agent_id":%q,"type":"http","target":%q,"success":true,"observed_at":%q}]}`, agentID, site.Target, time.Now().UTC().Format(time.RFC3339Nano))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	root := t.TempDir()
	caPath := filepath.Join(root, "control-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{BaseURL: srv.URL, Tenant: tenant, Token: "private-operator-token", CAFile: caPath}
	tokenDir := filepath.Join(root, "private-tokens")
	if err := mintInstallWave(cfg, []installSite{site}, tokenDir); err != nil {
		t.Fatal(err)
	}
	if err := mintInstallWave(cfg, []installSite{site}, tokenDir); err != nil {
		t.Fatal(err)
	}
	if mintCalls != 1 {
		t.Fatalf("repeated mint issued %d tokens, want one", mintCalls)
	}
	secret, err := os.ReadFile(filepath.Join(tokenDir, "branch"))
	if err != nil || string(secret) != "pjt_"+strings.Repeat("a", 64)+"\n" {
		t.Fatal("token was not persisted to the private file")
	}
	info, err := os.Stat(filepath.Join(tokenDir, "branch"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("token file was not owner-only")
	}
	if err := writeInstallJSON(installReceiptPath(root, 1), installReceipt{Wave: 1, Started: started}); err != nil {
		t.Fatal(err)
	}
	if err := verifyInstallWave(cfg, root, 1, []installSite{site}); err != nil {
		t.Fatal(err)
	}
	receipt, err := readInstallReceipt(root, 1)
	if err != nil || !receipt.Verified {
		t.Fatal("fresh heartbeat and real result did not verify the wave")
	}
}

func TestInstallPlanRejectsSecretFieldsAndUnsafeTargets(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "plan.json")
	if err := os.WriteFile(file, []byte(`{"version":"0.7.0","tenant_id":"11111111-1111-4111-8111-111111111111","control_url":"https://control.example","agent_address":"control.example:9443","control_ca_file":"ca.pem","mode":"online","sites":[],"enroll_token":"pjt_exposed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readInstallPlan(file); err == nil {
		t.Fatal("secret-bearing unknown field was silently admitted")
	}
	p := installPlan{Version: "0.7.0", TenantID: "11111111-1111-4111-8111-111111111111", ControlURL: "https://control.example", AgentAddress: "control.example:9443", ControlCAFile: "ca.pem", Mode: "online", Control: installControl{Environment: "existing"}, Sites: []installSite{{Name: "branch", Host: "branch.example", Environment: "linux", AgentID: "00000000-0000-4000-8000-000000000001", Target: "https://target.example/?token=private"}}}
	if err := validateInstallPlan(p); err == nil {
		t.Fatal("credential-capable target query was admitted")
	}
}
