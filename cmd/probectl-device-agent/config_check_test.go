// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigCheckPrintsCredentialFreePreviewWithoutNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.yaml")
	if err := os.WriteFile(path, []byte(`
apiVersion: probectl.io/device-agent/v1
tenant_id: tenant-private
collection_profile: topology-rich
devices:
  - address: 192.0.2.10
    transport: snmpv3
    credential: secret-reference-name
`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runConfigCheck([]string{"-config", path}, &out); err != nil {
		t.Fatalf("config-check: %v", err)
	}
	text := out.String()
	for _, required := range []string{
		`"profile": "topology-rich"`,
		`"address": "192.0.2.10"`,
		`"LLDP neighbors"`,
		`"network_requests_performed": false`,
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("preview missing %q:\n%s", required, text)
		}
	}
	for _, forbidden := range []string{"tenant-private", "secret-reference-name"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("preview leaked %q:\n%s", forbidden, text)
		}
	}
}

func TestConfigCheckFailsClosedBeforePreview(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.yaml")
	if err := os.WriteFile(path, []byte(`
apiVersion: probectl.io/device-agent/v1
tenant_id: tenant-private
collection_profile: downloaded-vendor-profile
devices:
  - address: 192.0.2.10
    transport: snmpv3
    credential: secret-reference-name
`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := runConfigCheck([]string{"-config", path}, &out)
	if err == nil || !strings.Contains(err.Error(), "unknown collection_profile") {
		t.Fatalf("error = %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("invalid config emitted preview: %s", out.String())
	}
}

func TestConfigCheckRequiresRegisteredIdentityForNetworkedDeviceAgent(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const agent = "22222222-2222-4222-8222-222222222222"
	for _, tc := range []struct {
		name, tenant, agent, wantErr string
	}{
		{"hostname fallback", tenant, "", "registered UUID agent_id"},
		{"unregistered tenant shape", "tenant-label", agent, "registered UUID tenant_id"},
		{"registered identity shape", tenant, agent, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "device.yaml")
			config := "apiVersion: probectl.io/device-agent/v1\ntenant_id: " + tc.tenant +
				"\nagent_id: " + tc.agent + "\nbus:\n  mode: kafka\n  brokers: [kafka.example:9093]\n" +
				"devices:\n  - address: 192.0.2.10\n    transport: snmpv3\n    credential: core-ro\n"
			if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err := runConfigCheck([]string{"-config", path}, &out)
			if tc.wantErr == "" {
				if err != nil || out.Len() == 0 {
					t.Fatalf("valid identity preview: err=%v bytes=%d", err, out.Len())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || out.Len() != 0 {
				t.Fatalf("invalid identity: err=%v preview_bytes=%d, want %q and no preview", err, out.Len(), tc.wantErr)
			}
		})
	}
	t.Run("evidence channel with local bus", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "device.yaml")
		config := `apiVersion: probectl.io/device-agent/v1
tenant_id: 11111111-1111-4111-8111-111111111111
agent_id: hostname-only
evidence:
  control_addr: control.example:9443
  rotate_url: https://control.example:8443
  cert_file: /tmp/collector-cert.pem
  key_file: /tmp/collector-key.pem
  ca_file: /tmp/control-ca.pem
devices:
  - address: 192.0.2.10
    transport: snmpv3
    credential: core-ro
`
		if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := runConfigCheck([]string{"-config", path}, &out); err == nil ||
			!strings.Contains(err.Error(), "registered UUID agent_id") || out.Len() != 0 {
			t.Fatalf("evidence with hostname identity: err=%v preview_bytes=%d", err, out.Len())
		}
	})
}
