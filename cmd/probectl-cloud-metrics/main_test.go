// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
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
