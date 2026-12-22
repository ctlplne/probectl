// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"strings"
	"testing"
)

func TestAnAgentNeedsNoConfigFile(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	t.Setenv("PROBECTL_AGENT_ENROLL_SERVER", "https://control.example:8443")
	t.Setenv("PROBECTL_AGENT_ENROLL_CA_PIN", pin)
	cfg, err := LoadWithoutFile()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ControlPlane.GRPCAddr != "control.example:9443" || cfg.Identity.Server != "https://control.example:8443" || cfg.Enroll.CAPin != pin ||
		cfg.TLS.CertFile != "/var/lib/probectl-agent/identity/cert.pem" || cfg.TLS.CAFile != "/var/lib/probectl-agent/identity/server-ca.pem" ||
		cfg.Buffer.Dir != DefaultBufferDir || cfg.Agent.Hostname == "" || len(cfg.Agent.Capabilities) == 0 || !cfg.Path.Enabled || !cfg.A2A.Enabled {
		t.Fatalf("config = %+v", cfg)
	}
	if cfg.TestSync.AllowPrivateTargets || cfg.A2A.AllowPrivateTargets {
		t.Fatal("tests may reach private addresses although nobody said so")
	}

	t.Setenv("PROBECTL_AGENT_ALLOW_PRIVATE_TARGETS", "true")
	t.Setenv("PROBECTL_AGENT_STATE_DIR", "/state")
	t.Setenv("PROBECTL_AGENT_HOSTNAME", "edge-1")
	t.Setenv("PROBECTL_AGENT_GRPC_ADDR", "agents.example:443")
	cfg, err = LoadWithoutFile()
	if err != nil || !cfg.TestSync.AllowPrivateTargets || !cfg.A2A.AllowPrivateTargets || cfg.TLS.KeyFile != "/state/identity/key.pem" ||
		cfg.Buffer.Dir != "/state/buffer" || cfg.Agent.Hostname != "edge-1" || cfg.ControlPlane.GRPCAddr != "agents.example:443" {
		t.Fatalf("overrides: %+v, %v", cfg, err)
	}

	for name, value := range map[string]string{"PROBECTL_AGENT_ALLOW_PRIVATE_TARGETS": "yes please", "PROBECTL_AGENT_ENROLL_SERVER": ""} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := LoadWithoutFile(); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("error = %v, want it to name %s", err, name)
			}
		})
	}
	t.Setenv("PROBECTL_AGENT_ENROLL_SERVER", "http://control.example:8443")
	if _, err := LoadWithoutFile(); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("a plaintext control plane: %v", err)
	}
}
