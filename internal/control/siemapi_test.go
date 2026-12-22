// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/siem"
)

func TestSIEMStatusAPIIsSanitized(t *testing.T) {
	cfg := &config.Config{
		HTTPAddr:         ":0",
		HSTSEnabled:      true,
		HSTSMaxAge:       time.Hour,
		AuthMode:         "dev",
		SIEMEnabled:      true,
		SIEMPreset:       "splunk",
		SIEMEndpoint:     "https://splunk.example:8088/services/collector/raw?token=nope",
		SIEMToken:        "super-secret-token",
		SIEMPollInterval: 15 * time.Second,
		SIEMBufferSize:   64,
		SIEMRedactKeys:   []string{"customer_email"},
	}
	srv := New(cfg, logging.New(io.Discard, "error", "json"), fakePinger{}, nil, nil, nil)
	rec := do(srv, http.MethodGet, "/v1/siem/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	var got siemStatus
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.SIEMRunning || !got.Enabled || !got.Configured {
		t.Fatalf("configured server with no attached worker must report stopped: %+v", got)
	}
	if got.Preset != "splunk" || got.Format != "cef" || got.EndpointHost != "splunk.example:8088" {
		t.Fatalf("unexpected SIEM posture: %+v", got)
	}
	if !got.EndpointConfigured || !got.EndpointTLSConfigured || !got.TokenConfigured {
		t.Fatalf("configured/token/TLS flags missing: %+v", got)
	}
	if got.AuditPollInterval != "15s" || got.BufferSize != 64 {
		t.Fatalf("poll/buffer posture = %+v", got)
	}
	if got.RedactKeyCount <= len(defaultRedactKeys) {
		t.Fatalf("redact count did not include custom keys: %+v", got)
	}

	for _, leak := range []string{"super-secret-token", "collector/raw", "token=nope"} {
		if strings.Contains(body, leak) {
			t.Fatalf("SIEM status leaked secret endpoint detail %q in %s", leak, body)
		}
	}
}

func TestSIEMStatusAPIDisabled(t *testing.T) {
	rec := do(testServer(fakePinger{}), http.MethodGet, "/v1/siem/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var got siemStatus
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Enabled || got.Configured || got.SIEMRunning || got.Reason != "disabled" {
		t.Fatalf("disabled status = %+v", got)
	}
	if got.AuditPollInterval != defaultSIEMAuditPollInterval.String() || got.BufferSize != defaultSIEMBufferSize {
		t.Fatalf("disabled defaults = %+v", got)
	}
}

func TestSIEMStatusRequiresHTTPSEndpoint(t *testing.T) {
	got := siemStatusFromConfig(&config.Config{
		SIEMEnabled:  true,
		SIEMEndpoint: "http://siem.example/ingest",
	})
	if got.Configured || got.SIEMRunning || got.Reason != "insecure_endpoint" || got.EndpointTLSConfigured {
		t.Fatalf("insecure endpoint status = %+v", got)
	}
}

func TestSIEMStatusDistinguishesLoopbackHTTPFromTLS(t *testing.T) {
	got := siemStatusFromConfig(&config.Config{
		SIEMEnabled:  true,
		SIEMEndpoint: "http://127.0.0.1:18080/ingest",
	})
	if !got.Configured || got.EndpointTLSConfigured || got.TLSRequired {
		t.Fatalf("loopback HTTP must remain allowed but report plaintext honestly: %+v", got)
	}
}

func TestSIEMStatusTracksLiveThreatWorker(t *testing.T) {
	formatter, ok := siem.NewFormatter("cef")
	if !ok {
		t.Fatal("CEF formatter unavailable")
	}
	queue := NewSIEMQueue(nil, siem.NewForwarder(formatter, &capSender{}, siem.Config{}, testLog()), 1, testLog())
	cfg := &config.Config{AuthMode: "dev", SIEMEnabled: true, SIEMEndpoint: "https://siem.example.test/ingest"}
	srv := New(cfg, logging.New(io.Discard, "error", "json"), fakePinger{}, nil, nil, nil).WithSIEMRunningProbe(queue.Running)
	read := func() siemStatus {
		t.Helper()
		rec := do(srv, http.MethodGet, "/v1/siem/status")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		var status siemStatus
		if err := json.NewDecoder(rec.Body).Decode(&status); err != nil {
			t.Fatal(err)
		}
		return status
	}
	if got := read(); !got.Configured || got.SIEMRunning {
		t.Fatalf("configured worker before Run = %+v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- queue.Run(ctx) }()
	deadline := time.Now().Add(time.Second)
	for !queue.Running() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := read(); !got.SIEMRunning {
		t.Fatalf("live worker reported stopped: %+v", got)
	}
	cancel()
	<-done
	if got := read(); got.SIEMRunning {
		t.Fatalf("stopped worker reported running: %+v", got)
	}
}
