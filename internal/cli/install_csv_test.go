// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReadInstallSitesCSVPreservesPerSiteSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.csv")
	header := []string{"name", "host", "environment", "telemetry", "target", "flow_allowed_sources", "device_address", "device_transport", "device_credential", "kubernetes_kube_context", "kubernetes_namespace", "kubernetes_release", "kubernetes_values", "cloud_region", "cloud_enrollment_secret", "cloud_placement", "rmm_vendor", "rmm_site_id", "ssh_port", "agent_id"}
	var data bytes.Buffer
	w := csv.NewWriter(&data)
	if err := w.Write(header); err != nil {
		t.Fatal(err)
	}
	for _, values := range []map[string]string{
		{"name": "branch", "host": "branch.example", "environment": "linux", "telemetry": "flow+device", "flow_allowed_sources": "10.0.0.0/8+192.0.2.0/24", "device_address": "10.0.0.1", "device_transport": "snmpv3", "device_credential": "snmp_ref", "ssh_port": "2222", "agent_id": "11111111-1111-4111-8111-111111111111"},
		{"name": "cluster", "environment": "kubernetes", "telemetry": "ebpf", "kubernetes_kube_context": "prod", "kubernetes_namespace": "observability", "kubernetes_release": "sensors", "kubernetes_values": "values.yaml"},
		{"name": "cloud", "environment": "aws", "telemetry": "synthetic", "cloud_region": "us-east-1", "cloud_enrollment_secret": "join-token-secret", "cloud_placement": `{"subnet":"subnet-1"}`},
		{"name": "managed", "environment": "rmm", "telemetry": "synthetic", "rmm_vendor": "ninjaone", "rmm_site_id": "site-1"},
	} {
		row := make([]string, len(header))
		for i, name := range header {
			row[i] = values[name]
		}
		if err := w.Write(row); err != nil {
			t.Fatal(err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sites, err := readInstallSitesCSV(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 4 {
		t.Fatalf("sites = %d, want 4", len(sites))
	}
	if !reflect.DeepEqual(sites[0].Flow, &installFlow{AllowedSources: []string{"10.0.0.0/8", "192.0.2.0/24"}}) ||
		!reflect.DeepEqual(sites[0].Device, &installDevice{Address: "10.0.0.1", Transport: "snmpv3", Credential: "snmp_ref"}) ||
		sites[0].SSHPort != 2222 || sites[0].AgentID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("collector/host settings lost: %+v", sites[0])
	}
	if !reflect.DeepEqual(sites[1].Kubernetes, &installKubernetes{KubeContext: "prod", Namespace: "observability", Release: "sensors", Values: "values.yaml"}) {
		t.Fatalf("kubernetes settings lost: %+v", sites[1])
	}
	if sites[2].Cloud == nil || sites[2].Cloud.Region != "us-east-1" ||
		sites[2].Cloud.EnrollmentSecret != "join-token-secret" || string(sites[2].Cloud.Placement) != `{"subnet":"subnet-1"}` {
		t.Fatalf("cloud settings lost: %+v", sites[2])
	}
	if !reflect.DeepEqual(sites[3].RMM, &installRMM{Vendor: "ninjaone", SiteID: "site-1"}) {
		t.Fatalf("RMM settings lost: %+v", sites[3])
	}
	plan := installPlan{Bus: &installBus{Brokers: []string{"broker.example:9092"}, CredentialsOn: "dropin"}}
	for _, site := range sites {
		if err := validateInstallSite(plan, site, map[string]bool{}); err != nil {
			t.Fatalf("CSV site %q was not plannable: %v", site.Name, err)
		}
	}
}

func TestReadInstallSitesCSVRejectsInvalidScalarFields(t *testing.T) {
	for _, tc := range []struct{ header, row, want string }{
		{"name,host,allow_private_target", "branch,branch.example,maybe", "allow_private_target must be true or false"},
		{"name,host,ssh_port", "branch,branch.example,not-a-port", "ssh_port must be a number"},
		{"name,host,sensor_ids", "branch,branch.example,not-json", "sensor_ids must be a JSON object"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sites.csv")
			if err := os.WriteFile(path, []byte(tc.header+"\n"+tc.row+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readInstallSitesCSV(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CSV field accepted or error unclear: %v", err)
			}
		})
	}
}

func TestReadInstallSitesCSVRejectsOversizedFileWithoutSilentlyDroppingRows(t *testing.T) {
	const limit = 4 << 20
	path := filepath.Join(t.TempDir(), "sites.csv")
	header := "name,host\n"
	firstRow := strings.Repeat("a", limit-len(header)-len(",host\n")) + ",host\n"
	if err := os.WriteFile(path, []byte(header+firstRow+"second,host\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readInstallSitesCSV(path); err == nil || !strings.Contains(err.Error(), "4 MiB") {
		t.Fatalf("oversized sites file was silently truncated: %v", err)
	}
}
