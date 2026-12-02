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
// tenant API token and mTLS data path as the rest of TestE2E. The installer
// generates the plan and verifies a heartbeat plus a successful HTTPS result
// that occurred after the wave began. Ansible host convergence is exercised
// separately on the released packages, because this local runner has no
// systemd-managed Linux host.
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
	_, stop, exited := startProc(t, work, "install-agent", agentBinary, []string{"-config", config}, nil)
	defer stop()

	cliBinary := filepath.Join(work, "probectl-install-cli")
	runCmd(t, root, nil, "go", "build", "-o", cliBinary, "./cmd/probectl")
	intent := map[string]any{
		"version": "0.7.0", "tenant_id": tenantA, "control_url": enrollBase,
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
	runCmd(t, root, nil, cliBinary, "install", "plan", "--file", intentPath, "--out", planDir,
		"--assets", filepath.Join(root, "deploy", "ansible"))
	receipt, err := json.Marshal(map[string]any{"wave": 1, "started": time.Now().UTC(), "verified": false})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(planDir, "wave-1.receipt.json"), receipt, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	verify := exec.CommandContext(ctx, cliBinary, "install", "verify", "--dir", planDir, "--wave", "1")
	verify.Env = append(os.Environ(), "PROBECTL_TENANT="+tenantA, "PROBECTL_API_TOKEN="+tenantAPI.token)
	if out, err := verify.CombinedOutput(); err != nil {
		if agentErr := exited(); agentErr != nil {
			t.Fatalf("site agent exited before installer verification: %v", agentErr)
		}
		t.Fatalf("installer did not observe a fresh tenant-owned heartbeat and real HTTPS result: %v: %s", err, out)
	}
	if _, found := resultsLatest(t, tenantAPI, agentID, "http", target); !found {
		t.Fatal("installer reported success without a real successful HTTPS result")
	}
	t.Log("generated branch plan + stdin enrollment + private HTTPS probe + tenant-scoped CLI verify passed on the release-shaped stack")
}
