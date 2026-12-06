// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadBGPAnalyzerRuntimeBuildsTenantBoundReplay(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "analyzer.json")
	if err := os.WriteFile(configFile, []byte(`{"tenant_id":"tenant-a","monitored_prefixes":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PROBECTL_BGP_ANALYZER_CONFIG":      configFile,
		"PROBECTL_BGP_ANALYZER_SOURCE":      "replay",
		"PROBECTL_BGP_ANALYZER_SOURCE_FILE": "/fixtures/ris.jsonl",
		"PROBECTL_BUS_MODE":                 "kafka",
		"PROBECTL_BUS_BROKERS":              "kafka-0:9093, kafka-1:9093",
		"PROBECTL_BUS_TLS_ENABLED":          "true",
		"PROBECTL_BUS_SASL_PASSWORD":        "do-not-pass-to-python",
		"PATH":                              "/usr/bin",
	}
	rt, err := loadBGPAnalyzerRuntime(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if rt.process.TenantID != "tenant-a" || rt.process.Restart {
		t.Fatalf("process = %+v, want tenant-a finite replay", rt.process)
	}
	if got := strings.Join(rt.process.Args, " "); !strings.Contains(got, "--replay /fixtures/ris.jsonl") {
		t.Fatalf("args = %q", got)
	}
	if strings.Contains(strings.Join(rt.process.Env, "\n"), "do-not-pass-to-python") {
		t.Fatal("Kafka secret leaked into Python subprocess environment")
	}
	if len(rt.brokers) != 2 || !rt.security.TLSEnabled {
		t.Fatalf("bus runtime = brokers %v security %+v", rt.brokers, rt.security)
	}
	if rt.process.BusNamespace != "" {
		t.Fatalf("no lane configured, got %q", rt.process.BusNamespace)
	}

	// DPR-049 / WIRE-001: the tenant's lane, printed by collector registration,
	// is what the runner publishes on (strict-lane deployments refuse the shared lane).
	env["PROBECTL_BGP_ANALYZER_BUS_NAMESPACE"] = "t-acme"
	rt, err = loadBGPAnalyzerRuntime(func(k string) string { return env[k] })
	if err != nil || rt.process.BusNamespace != "t-acme" {
		t.Fatalf("lane runtime = %q, %v; want the t-acme lane", rt.process.BusNamespace, err)
	}
}

func TestLoadBGPAnalyzerRuntimeFailsClosed(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "analyzer.json")
	if err := os.WriteFile(configFile, []byte(`{"tenant_id":"tenant-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "missing config", env: map[string]string{}, want: "CONFIG is required"},
		{name: "missing source", env: map[string]string{"PROBECTL_BGP_ANALYZER_CONFIG": configFile}, want: "SOURCE is required"},
		{name: "separate memory bus", env: map[string]string{"PROBECTL_BGP_ANALYZER_CONFIG": configFile, "PROBECTL_BGP_ANALYZER_SOURCE": "ris-live", "PROBECTL_BUS_MODE": "memory"}, want: "must be kafka"},
		{name: "finite source needs file", env: map[string]string{"PROBECTL_BGP_ANALYZER_CONFIG": configFile, "PROBECTL_BGP_ANALYZER_SOURCE": "mrt", "PROBECTL_BUS_MODE": "kafka"}, want: "SOURCE_FILE is required"},
		{name: "malformed tenant lane", env: map[string]string{"PROBECTL_BGP_ANALYZER_CONFIG": configFile, "PROBECTL_BGP_ANALYZER_SOURCE": "ris-live",
			"PROBECTL_BGP_ANALYZER_BUS_NAMESPACE": "BAD NS", "PROBECTL_BUS_MODE": "kafka", "PROBECTL_BUS_BROKERS": "kafka-0:9093"}, want: "PROBECTL_BGP_ANALYZER_BUS_NAMESPACE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadBGPAnalyzerRuntime(func(k string) string { return tc.env[k] })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestAnalyzerConfigTenantBoundsFile(t *testing.T) {
	const document = `{"tenant_id":"tenant-a"}`
	cases := []struct {
		name    string
		size    int
		wantErr string
	}{
		{name: "exact limit", size: maxAnalyzerConfigBytes},
		{name: "one byte over", size: maxAnalyzerConfigBytes + 1, wantErr: "exceeds 1048576 bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "analyzer.json")
			content := append([]byte(document), make([]byte, tc.size-len(document))...)
			for i := len(document); i < len(content); i++ {
				content[i] = ' '
			}
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}

			got, err := analyzerConfigTenant(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("analyzerConfigTenant() error = %v", err)
				}
				if got != "tenant-a" {
					t.Fatalf("analyzerConfigTenant() = %q, want tenant-a", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("analyzerConfigTenant() error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestBGPAnalyzerSupportsDurableNATS(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "analyzer.json")
	if err := os.WriteFile(configFile, []byte(`{"tenant_id":"tenant-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PROBECTL_BGP_ANALYZER_CONFIG":        configFile,
		"PROBECTL_BGP_ANALYZER_SOURCE":        "ris-live",
		"PROBECTL_BGP_ANALYZER_BUS_NAMESPACE": "t-acme",
		"PROBECTL_BUS_MODE":                   "nats",
		"PROBECTL_BUS_BROKERS":                "tls://nats:4222",
		"PROBECTL_BUS_TLS_ENABLED":            "true",
		"PROBECTL_BUS_TLS_CA_FILE":            "/certs/ca.crt",
		"PROBECTL_BUS_SASL_PASSWORD":          "not-for-python",
	}
	rt, err := loadBGPAnalyzerRuntime(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if rt.busMode != "nats" || len(rt.brokers) != 1 || rt.brokers[0] != "tls://nats:4222" || !rt.security.TLSEnabled || rt.process.BusNamespace != "t-acme" {
		t.Fatalf("incorrect NATS transport or lane: %+v", rt)
	}
	if strings.Contains(strings.Join(rt.process.Env, "\n"), "not-for-python") {
		t.Fatal("bus credential leaked into Python")
	}
	env["PROBECTL_BUS_BROKERS"] = ""
	if _, err = loadBGPAnalyzerRuntime(func(k string) string { return env[k] }); err == nil {
		t.Fatal("NATS without broker accepted")
	}
}

func TestBGPAnalyzerNATSRefusesControlBrokerPrincipal(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "analyzer.json")
	if err := os.WriteFile(configFile, []byte(`{"tenant_id":"tenant-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PROBECTL_BGP_ANALYZER_CONFIG":        configFile,
		"PROBECTL_BGP_ANALYZER_SOURCE":        "ris-live",
		"PROBECTL_BGP_ANALYZER_BUS_NAMESPACE": "t-a",
		"PROBECTL_BUS_MODE":                   "nats",
		"PROBECTL_BUS_BROKERS":                "tls://127.0.0.1:1",
		"PROBECTL_BUS_TLS_ENABLED":            "true",
		"PROBECTL_BUS_SASL_MECHANISM":         "plain",
		"PROBECTL_BUS_SASL_USER":              "probectl-control",
		"PROBECTL_BUS_SASL_PASSWORD":          "test-only-password",
	}
	err := runBGPAnalyzer(func(k string) string { return env[k] })
	if err == nil || !strings.Contains(err.Error(), "requires the tenant-t-a broker principal") {
		t.Fatalf("BGP bridge accepted the global NATS principal: %v", err)
	}
}
