// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// proveInstallFrontDoorHTTP uses the same release-shaped TLS control plane,
// tenant API token and mTLS data path as the rest of TestE2E, and drives the
// install front door the way an operator does: a sealed deployment bundle, a
// plan, a named approval, then `install run`. The installer must refuse to
// call the wave done until this tenant's registry shows a connection, at the
// plan's version, and a successful HTTPS result that are both newer than the
// run. Host convergence itself (packages, systemd) is exercised on released
// packages in test/install-lab, because this runner has no systemd-managed
// Linux host: here ansible-playbook is a stand-in that reports the host done.
func proveInstallFrontDoorHTTP(t *testing.T, root, work, agentBinary, enrollBase, grpcAddr, apiPort, ca string,
	mint func(...string) string, tenantAPI api) {
	t.Helper()
	const agentID = "a7000000-0000-4000-8000-000000000009"
	const site = "install-branch"
	target := "https://127.0.0.1:" + apiPort + "/readyz"
	token := mintEnrollTokenTTL(t, mint, tenantA, agentID, site, "10m")
	identity := filepath.Join(work, "install-identity")
	enroll := exec.Command(agentBinary, "enroll", "--server", enrollBase, "--expected-tenant", tenantA,
		"--token-stdin", "--ca-file", ca, "--dir", identity, "--hostname", site)
	enroll.Dir = work
	enroll.Stdin = strings.NewReader(token + "\n")
	if err := enroll.Run(); err != nil {
		t.Fatalf("private-stdin enrollment of the site agent failed: %v", err)
	}
	config := filepath.Join(work, "install-agent.yaml")
	writeFile(t, config, fmt.Sprintf(`apiVersion: probectl.io/agent/v1
control_plane:
  grpc_addr: %q
identity:
  server: %q
tls:
  cert_file: %q
  key_file: %q
  ca_file: %q
  canary_ca_dir: %q
agent:
  hostname: %q
  heartbeat_interval: 1s
buffer:
  dir: %q
  max_records: 100
  drain_pace: 100ms
canaries:
  - type: http
    target: %q
    interval: 1s
    timeout: 5s
    params:
      allow_private_targets: "true"
      ca_file: %q
`, grpcAddr, enrollBase, filepath.Join(identity, "cert.pem"), filepath.Join(identity, "key.pem"), ca,
		filepath.Dir(ca), site, filepath.Join(work, "install-buffer"), target, ca))
	// The site agent is built at the version the plan pins, as a released
	// package would be: the installer compares the two.
	// (The control plane also refuses an agent outside its version skew, so
	// the fixture uses this checkout's own version.)
	versionFile, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	planVersion := strings.TrimSpace(string(versionFile))
	siteAgent := filepath.Join(work, "probectl-agent-"+planVersion)
	runCmd(t, root, nil, "go", "build", "-ldflags", "-X github.com/ctlplne/probectl/internal/version.Version=v"+planVersion,
		"-o", siteAgent, "./cmd/probectl-agent")
	_, stop, exited := startProc(t, work, "install-agent", siteAgent, []string{"-config", config}, nil)
	defer stop()

	cliBinary := filepath.Join(work, "probectl-install-cli")
	runCmd(t, root, nil, "go", "build", "-o", cliBinary, "./cmd/probectl")
	bundle, tools := installFixtureBundle(t, root, work, cliBinary, planVersion)
	intent := map[string]any{
		"version": planVersion, "tenant_id": tenantA, "control_url": enrollBase,
		"agent_address": grpcAddr, "control_ca_file": ca, "mode": "online",
		"control": map[string]string{"environment": "existing"},
		"sites": []map[string]any{{"name": site, "host": "127.0.0.1", "environment": "linux",
			"agent_id": agentID, "target": target, "target_ca_file": ca, "allow_private_target": true}},
	}
	intentData, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	intentPath, planDir := filepath.Join(work, "install-intent.json"), filepath.Join(work, "install-deployment")
	if err := os.WriteFile(intentPath, intentData, 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "PATH="+tools+string(os.PathListSeparator)+os.Getenv("PATH"),
		"PROBECTL_INSTALL_BUNDLE="+bundle, "PROBECTL_TENANT="+tenantA, "PROBECTL_API_TOKEN="+tenantAPI.token)
	install := func(wantExit int, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, cliBinary, append([]string{"install"}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		got := 0
		if err != nil {
			exit, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("install %v: %v: %s", args, err, out)
			}
			got = exit.ExitCode()
		}
		if got != wantExit {
			if agentErr := exited(); agentErr != nil {
				t.Fatalf("site agent exited during the install: %v", agentErr)
			}
			t.Fatalf("install %v exited %d, want %d: %s", args, got, wantExit, out)
		}
		return string(out)
	}
	tokens := filepath.Join(work, "install-tokens")
	install(0, "plan", "--file", intentPath, "--out", planDir)
	if out := install(3, "run", "--dir", planDir, "--token-dir", tokens); !strings.Contains(out, "waiting for approval of wave 1") {
		t.Fatalf("an unapproved wave was not held for a human: %s", out)
	}
	install(0, "approve", "--dir", planDir, "--wave", "1", "--by", "e2e-operator", "--reason", "release-shaped proof")
	if out := install(0, "run", "--dir", planDir, "--token-dir", tokens); !strings.Contains(out, "install wave 1: complete") {
		t.Fatalf("installer did not observe a fresh tenant-owned connection and real HTTPS result: %s", out)
	}
	if _, found := resultsLatest(t, tenantAPI, agentID, "http", target); !found {
		t.Fatal("installer reported success without a real successful HTTPS result")
	}
	t.Log("sealed bundle + plan + human approval + install run + tenant-scoped fresh evidence passed on the release-shaped stack")
}

// installFixtureBundle seals a deployment bundle from this checkout's role and
// playbooks with the CLI's own sealer, and returns it with a directory of
// stand-in tools. cosign is a stand-in because only the release workflow can
// sign a ledger; signature and tamper refusal are owned by internal/cli tests
// and by the release replay against the published bundle.
func installFixtureBundle(t *testing.T, root, work, cliBinary, version string) (bundle, tools string) {
	t.Helper()
	bundle, tools = filepath.Join(work, "probectl-deploy-"+version), filepath.Join(work, "install-tools")
	runCmd(t, root, nil, "mkdir", "-p", filepath.Join(bundle, "packaging"), filepath.Join(bundle, "packages"), tools)
	runCmd(t, root, nil, "cp", "-R", filepath.Join(root, "deploy", "ansible"), filepath.Join(bundle, "packaging", "ansible"))
	for _, name := range []string{"probectl-agent_" + version + "_amd64.deb", "probectl-agent_" + version + "_arm64.deb",
		"probectl-agent-" + version + "-1.x86_64.rpm", "probectl-agent-" + version + "-1.aarch64.rpm"} {
		writeFile(t, filepath.Join(bundle, "packages", name), "fixture package "+name)
		writeFile(t, filepath.Join(bundle, "packages", name+".sigstore.json"), "fixture proof "+name)
	}
	writeFile(t, filepath.Join(bundle, "trusted-root.json"), "{}")
	// Not a key or a real image: a placeholder digest in the ledger's format.
	writeFile(t, filepath.Join(bundle, "IMAGE-VERIFICATION.txt"),
		"probectl-control ghcr.io/ctlplne/probectl-control@sha256:"+strings.Repeat("ab", 32)+"\n")
	runCmd(t, root, nil, cliBinary, "install", "bundle", "seal", "--dir", bundle, "--version", version, "--kind", "deploy")
	writeFile(t, filepath.Join(bundle, "bundle.json.sigstore.json"), "{}")
	writeFile(t, filepath.Join(tools, "cosign"), "#!/bin/sh\nexit 0\n")
	// The stand-in reports every host of the wave converged, the way the real
	// play does: one result file per host on the controller.
	writeFile(t, filepath.Join(tools, "ansible-playbook"), `#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
inventory = json.load(open(args[args.index("-i") + 1]))
results = json.loads(args[args.index("-e") + 1])["probectl_install_results_dir"]
for name in inventory["all"]["children"]["probectl_agents"]["hosts"]:
    json.dump({"ok": True}, open(os.path.join(results, name + ".json"), "w"))
`)
	for _, tool := range []string{"cosign", "ansible-playbook"} {
		if err := os.Chmod(filepath.Join(tools, tool), 0o755); err != nil { // #nosec G302 -- test stand-in executables
			t.Fatal(err)
		}
	}
	return bundle, tools
}
