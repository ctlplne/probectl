// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

func TestRunDryRunParsesCloudMetrics(t *testing.T) {
	var out bytes.Buffer
	raw := `{"namespace":"AWS/EC2","metric_name":"NetworkIn","timestamp":"2026-06-30T12:00:00Z","value":1}`
	err := run([]string{
		"-provider", "aws_cloudwatch_export",
		"-tenant", "tenant-a",
		"-url", "https://probectl.example",
		"-dry-run",
	}, func(string) string { return "" }, strings.NewReader(raw), &out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "validated 1 cloud metric samples") {
		t.Fatalf("out = %q", out.String())
	}
}

func TestRunPostsRemoteWriteToProbectlAPI(t *testing.T) {
	var sawTenant, sawMetric bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/prometheus/write" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if r.Header.Get("X-Probectl-Tenant") == "tenant-a" {
			sawTenant = true
		}
		body, _ := io.ReadAll(r.Body)
		series, err := promapi.DecodeRemoteWrite(body, "tenant-a", promapi.WriteLimits{})
		if err != nil {
			t.Fatalf("decode remote-write: %v", err)
		}
		if len(series) == 1 && series[0].Metric == "probectl_cloud_aws_networkin" && series[0].Labels["tenant_id"] == "tenant-a" {
			sawMetric = true
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	var out bytes.Buffer
	raw := `{"namespace":"AWS/EC2","metric_name":"NetworkIn","timestamp":"2026-06-30T12:00:00Z","value":1}`
	err := run([]string{
		"-provider", "aws_cloudwatch_export",
		"-tenant", "tenant-a",
		"-url", srv.URL,
	}, func(string) string { return "" }, strings.NewReader(raw), &out)
	if err != nil {
		t.Fatal(err)
	}
	if !sawTenant || !sawMetric {
		t.Fatalf("sawTenant=%t sawMetric=%t out=%q", sawTenant, sawMetric, out.String())
	}
}

func TestRunTrustsOperatorPrivateCAWithoutSkippingTLSVerification(t *testing.T) {
	var posted atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/prometheus/write" || r.Header.Get("X-Probectl-Tenant") != "tenant-a" || r.Header.Get("Authorization") != "Bearer local-test-token" {
			t.Errorf("unexpected remote-write request: path=%s tenant=%s", r.URL.Path, r.Header.Get("X-Probectl-Tenant"))
		}
		posted.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "private-ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	raw := `{"namespace":"AWS/EC2","metric_name":"NetworkIn","timestamp":"2026-06-30T12:00:00Z","value":1}`
	args := []string{"-provider", "aws_cloudwatch_export", "-tenant", "tenant-a", "-url", srv.URL}
	tokenEnv := func(key string) string {
		if key == "PROBECTL_API_TOKEN" {
			return "local-test-token"
		}
		return ""
	}
	if err := run(args, tokenEnv, strings.NewReader(raw), io.Discard); err == nil {
		t.Fatal("private CA unexpectedly trusted without an operator bundle")
	}
	if posted.Load() != 0 {
		t.Fatal("untrusted TLS endpoint received telemetry")
	}
	var out bytes.Buffer
	env := func(key string) string {
		if key == "PROBECTL_CA_FILE" {
			return caFile
		}
		return tokenEnv(key)
	}
	if err := run(args, env, strings.NewReader(raw), &out); err != nil {
		t.Fatalf("private CA import: %v", err)
	}
	if posted.Load() != 1 || !strings.Contains(out.String(), "imported 1 cloud metric samples") {
		t.Fatalf("posted=%d out=%q", posted.Load(), out.String())
	}
	missingCA := filepath.Join(t.TempDir(), "missing-ca.pem")
	badEnv := func(key string) string {
		if key == "PROBECTL_CA_FILE" {
			return missingCA
		}
		return tokenEnv(key)
	}
	if err := run(args, badEnv, strings.NewReader(raw), io.Discard); err == nil {
		t.Fatal("unreadable CA bundle did not fail closed")
	}
	if posted.Load() != 1 {
		t.Fatal("invalid CA bundle allowed a remote-write request")
	}
	if err := run(append(args, "-ca-file", caFile), badEnv, strings.NewReader(raw), io.Discard); err != nil {
		t.Fatalf("-ca-file did not override the environment: %v", err)
	}
	if posted.Load() != 2 {
		t.Fatalf("override posted %d requests, want 2", posted.Load())
	}
}

func TestRunReportsAcknowledgedSamplesBeforePartialFailure(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	raw := strings.Join([]string{
		`{"namespace":"AWS/EC2","metric_name":"NetworkIn","timestamp":"2026-06-30T12:00:00Z","value":1}`,
		`{"namespace":"AWS/EC2","metric_name":"NetworkIn","timestamp":"2026-06-30T12:01:00Z","value":2}`,
	}, "\n")
	var out bytes.Buffer
	err := run([]string{"-provider", "aws_cloudwatch_export", "-tenant", "tenant-a", "-url", srv.URL, "-batch-size", "1"},
		func(string) string { return "" }, strings.NewReader(raw), &out)
	if err == nil || !strings.Contains(err.Error(), "1 of 2 samples acknowledged") ||
		!strings.Contains(err.Error(), "failed batch may have been accepted") {
		t.Fatalf("partial failure must report acknowledged count and ambiguous failed batch: %v", err)
	}
	if requests.Load() != 2 || out.Len() != 0 {
		t.Fatalf("requests=%d success output=%q", requests.Load(), out.String())
	}
}

func TestRunRejectsBearerTokenInProcessArguments(t *testing.T) {
	const sentinel = "local-test-token"
	forms := []struct {
		name string
		args []string
	}{
		{"short", []string{"-token", sentinel}},
		{"long", []string{"--token", sentinel}},
		{"short-equals", []string{"-token=" + sentinel}},
		{"long-equals", []string{"--token=" + sentinel}},
	}
	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			args := append([]string{"-provider", "aws_cloudwatch_export", "-tenant", "tenant-a", "-dry-run"}, form.args...)
			err := run(args, func(string) string { return "" }, strings.NewReader(`{"namespace":"AWS/EC2","metric_name":"NetworkIn","timestamp":"2026-06-30T12:00:00Z","value":1}`), io.Discard)
			if err == nil || !strings.Contains(err.Error(), "PROBECTL_API_TOKEN") || strings.Contains(err.Error(), sentinel) {
				t.Fatalf("argv bearer must be refused without echoing it: %v", err)
			}
		})
	}
}

func TestRemoteWriteRefusesRedirectBeforeCredentialsOrTelemetryMove(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var followed atomic.Int32
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				followed.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer sink.Close()
			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", sink.URL+"/capture")
				w.WriteHeader(code)
			}))
			defer origin.Close()

			const token = "canary-enrollment-secret"
			err := postRemoteWrite(t.Context(), origin.Client(), origin.URL, "tenant-a", token, []tsdb.Series{{
				Metric: "probectl_cloud_test", Labels: map[string]string{"tenant_id": "tenant-a"}, Value: 1, TimeMillis: 1,
			}})
			if err == nil {
				t.Fatal("redirected remote-write appeared successful")
			}
			if followed.Load() != 0 {
				t.Fatalf("remote-write followed %d redirect(s), moving credentials or telemetry", followed.Load())
			}
			if strings.Contains(err.Error(), token) {
				t.Fatalf("redirect error exposed bearer token: %v", err)
			}
		})
	}
}
