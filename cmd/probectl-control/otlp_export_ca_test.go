// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"golang.org/x/sync/errgroup"

	"github.com/ctlplne/probectl/internal/config"
)

func TestOTLPExportUsesConfiguredPrivateCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/metrics" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Error("collector received unexpected path or authorization header")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "collector-ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PROBECTL_SESSION_HMAC_KEY":     strings.Repeat("ab", 32),
		"PROBECTL_DATABASE_URL":         "postgres://probectl:localtest@127.0.0.1/probectl",
		"PROBECTL_OTLP_EXPORT_PROTOCOL": "http",
		"PROBECTL_OTLP_EXPORT_ENDPOINT": srv.URL + "/v1/metrics",
		"PROBECTL_OTLP_EXPORT_TOKEN":    "tok",
		"PROBECTL_OTLP_EXPORT_CA_FILE":  caFile,
	}
	cfg, err := config.Load(func(key string) string { return env[key] })
	if err != nil {
		t.Fatal(err)
	}
	exporter, err := buildOTLPExporter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exporter.ExportMetrics(ctx, &colmetricspb.ExportMetricsServiceRequest{}); err != nil {
		t.Fatalf("private-CA HTTPS collector should accept export: %v", err)
	}
}

func TestOTLPExportTenantPrivateCAFailsClosed(t *testing.T) {
	cfg := &config.Config{OTLPExportTenantEndpoints: map[string]config.OTLPExportTarget{
		"tenant-a": {Endpoint: "https://a.example:4318/v1/metrics", Protocol: "http"},
		"tenant-b": {Endpoint: "https://b.example:4318/v1/metrics", Protocol: "http", CAFile: filepath.Join(t.TempDir(), "missing-ca.pem")},
	}}
	if _, err := buildOTLPExportRouter(cfg); err == nil || !strings.Contains(err.Error(), `tenant "tenant-b"`) {
		t.Fatalf("one tenant's unreadable CA file must fail startup with that tenant identified: %v", err)
	}
}

func TestOTLPExportOnlyConfigurationStartsWithoutReceiver(t *testing.T) {
	cfg := &config.Config{
		OTLPExportEndpoint: "https://collector.example:4318/v1/metrics",
		OTLPExportProtocol: "http",
		OTLPExportCAFile:   filepath.Join(t.TempDir(), "missing-ca.pem"),
	}
	if cfg.OTLPEnabled() || !cfg.OTLPExportEnabled() {
		t.Fatal("test must have export enabled and receiver disabled")
	}
	// A missing CA file is a safe sentinel: export-only startup must reach the
	// exporter constructor and fail closed before any broker or DB access.
	err := startOTLPSubsystems(context.Background(), new(errgroup.Group), cfg, nil, nil, nil, nil, nil, nil, slog.Default())
	if err == nil || !strings.Contains(err.Error(), "read client CA file") {
		t.Fatalf("export-only startup skipped the configured exporter: %v", err)
	}
}
