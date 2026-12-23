// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/enroll"
)

func (p *releaseFlowReport) preparePacketIdentity(t *testing.T, cli func(...string) string, agent, hostname, ca, address string, env map[string]string) {
	t.Helper()
	if address == "" {
		t.Fatal("real packet metadata requires the existing mTLS evidence listener")
	}
	directory := registerIdentity(t, p.api, cli, p.tenant, agent, "entity", hostname, ca)
	certFile, keyFile, caFile := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem"), filepath.Join(directory, "server-ca.pem")
	env["PROBECTL_FLOW_EVIDENCE_CONTROL_ADDR"] = address
	env["PROBECTL_FLOW_EVIDENCE_ROTATE_URL"] = p.api.base + "/enroll/agent/rotate"
	env["PROBECTL_FLOW_EVIDENCE_CERT_FILE"] = certFile
	env["PROBECTL_FLOW_EVIDENCE_KEY_FILE"] = keyFile
	env["PROBECTL_FLOW_EVIDENCE_CA_FILE"] = caFile
	env["PROBECTL_FLOW_EVIDENCE_SERVER_NAME"] = "localhost"
	env["PROBECTL_FLOW_EVIDENCE_EXPORTERS"] = "127.0.0.1"
}

// registerIdentity redeems a pinned one-time token for a collector's own
// certificate on one plane, and returns the directory with cert.pem, key.pem and
// server-ca.pem. The key never leaves this host.
func registerIdentity(t *testing.T, tenantAPI api, cli func(...string) string, tenant, agent, plane, hostname, ca string) string {
	t.Helper()
	csr, key, err := crypto.CreateCSR(hostname)
	if err != nil {
		t.Fatal("create the collector's CSR:", err)
	}
	defer clear(key)
	token := mintEnrollTokenTTL(t, cli, tenant, agent, hostname, "10m")
	var registration struct {
		TenantID string           `json:"tenant_id"`
		AgentID  string           `json:"agent_id"`
		Plane    string           `json:"plane"`
		SVID     *enroll.Identity `json:"svid"`
	}
	tenantAPI.json(t, http.StatusCreated, http.MethodPost, "/v1/collectors/register",
		map[string]string{"token": token, "plane": plane, "hostname": hostname, "csr_pem": string(csr)}, &registration)
	want := map[string]string{"entity": crypto.EntitySPIFFEID(tenant, agent), "ebpf": crypto.EBPFSPIFFEID(tenant, agent)}[plane]
	if registration.TenantID != tenant || registration.AgentID != agent || registration.Plane != plane ||
		registration.SVID == nil || registration.SVID.SPIFFEID != want || registration.SVID.CertPEM == "" {
		t.Fatal("registration changed the collector's exact tenant, agent or restricted identity")
	}
	trust, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal("read the public server CA:", err)
	}
	directory := t.TempDir()
	for name, body := range map[string][]byte{"cert.pem": []byte(registration.SVID.CertPEM), "key.pem": key, "server-ca.pem": trust} {
		if err := os.WriteFile(filepath.Join(directory, name), body, 0o600); err != nil {
			t.Fatal("write the collector's identity:", err)
		}
	}
	return directory
}
