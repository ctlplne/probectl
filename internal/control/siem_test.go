// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/siem"
)

func testLog() *slog.Logger { return logging.New(io.Discard, "error", "json") }

// capSender captures delivered payloads and can fail its first N calls (to
// exercise retry). Shared by the unit + integration SIEM tests.
type capSender struct {
	mu        sync.Mutex
	got       [][]byte
	failFirst int
	calls     int
}

func (c *capSender) Send(_ context.Context, p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.calls <= c.failFirst {
		return errors.New("siem unavailable")
	}
	c.got = append(c.got, append([]byte(nil), p...))
	return nil
}

func (c *capSender) records() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.got))
	copy(out, c.got)
	return out
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition not met before deadline")
}

// A threat signal mapped through the forwarder reaches the sink as a CEF record
// tagged cat=threat — the SOC sees the raw confidence-scored signal.
func TestSIEMThreatSignalForwardedAsCEF(t *testing.T) {
	snk := &capSender{}
	fmtr, _ := siem.NewFormatter("cef")
	fw := siem.NewForwarder(fmtr, snk, siem.Config{BufferSize: 8, RetryBackoff: time.Millisecond}, testLog())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = fw.Run(ctx); close(done) }()

	sig := incident.Signal{
		TenantID: "t-threat", Plane: "threat", Kind: "ioc.botnet_c2",
		Severity: incident.SeverityCritical, Title: "C2 beacon", Target: "203.0.113.7",
		OccurredAt: time.Now(),
	}
	if err := fw.Enqueue(ctx, signalToSIEM(sig)); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	waitFor(t, func() bool { return len(snk.records()) == 1 })
	cancel()
	<-done

	rec := string(snk.records()[0])
	if !strings.HasPrefix(rec, "CEF:0|probectl|probectl|") || !strings.Contains(rec, "cat=threat") {
		t.Fatalf("unexpected threat record: %s", rec)
	}
}

func TestAuditToSIEMRedactsAndMaps(t *testing.T) {
	redact := redactionSet([]string{"Department"}) // case-insensitive extension
	ev := audit.Event{
		Seq: 7, Actor: "alice@example.com", Action: "alert.create", Target: "rule-1",
		Hash: "deadbeef", CreatedAt: time.Now(),
		Data: map[string]any{
			"outcome":    "success",
			"password":   "hunter2",
			"department": "secops",
			"count":      float64(3),
			"enabled":    true,
		},
	}
	got := auditToSIEM("tenant-A", ev, redact, false)
	if got.TenantID != "tenant-A" || got.Category != siem.CategoryAudit {
		t.Fatalf("tenant/category: %+v", got)
	}
	if got.Actor != "a***@example.com" || got.Action != "alert.create" || got.Target != "rule-1" {
		t.Fatalf("core fields: %+v", got)
	}
	if got.Outcome != "success" || got.Severity != siem.SeverityInfo {
		t.Fatalf("outcome/severity: %+v", got)
	}
	if got.Attributes["password"] != "[redacted]" || got.Attributes["department"] != "[redacted]" {
		t.Fatalf("redaction failed: %v", got.Attributes)
	}
	if got.Attributes["count"] != "3" || got.Attributes["enabled"] != "true" {
		t.Fatalf("value stringify: %v", got.Attributes)
	}
	if got.Attributes["audit.seq"] != "7" || got.Attributes["audit.hash"] != "deadbeef" {
		t.Fatalf("traceability attrs: %v", got.Attributes)
	}
}

func TestAuditToSIEMRedactsPIIPatternsBeforeFormatting(t *testing.T) {
	ev := audit.Event{
		Seq:       8,
		Actor:     "jane.admin@example.com",
		Action:    "directory.review",
		Target:    "https://users.example.test/u/alice@example.com/sessions/123456789?token=urlsecret#frag",
		Hash:      "cafebabe",
		CreatedAt: time.Now(),
		Data: map[string]any{
			"outcome":    "success",
			"message":    "reset for alice@example.com from 198.51.100.7 token=supersecret bearer supersecrettoken",
			"session_id": "sess-001",
			"url":        "https://api.example.test/users/bob@example.com?api_key=urlsecret",
			"note":       "Authorization: Bearer abcdefghijklmnop",
		},
	}
	got := auditToSIEM("tenant-A", ev, redactionSet(nil), false)

	if got.Actor != "j***@example.com" {
		t.Fatalf("actor not redacted: %q", got.Actor)
	}
	for _, leak := range []string{
		"jane.admin@example.com",
		"alice@example.com",
		"bob@example.com",
		"198.51.100.7",
		"supersecret",
		"supersecrettoken",
		"urlsecret",
		"abcdefghijklmnop",
		"123456789",
	} {
		if eventContains(got, leak) {
			t.Fatalf("canonical SIEM event leaked %q: %+v attrs=%v", leak, got, got.Attributes)
		}
	}
	for _, name := range []string{"syslog", "cef", "ecs", "otlp"} {
		fmtr, ok := siem.NewFormatter(name)
		if !ok {
			t.Fatalf("formatter %s missing", name)
		}
		out := string(fmtr.Format(got))
		for _, leak := range []string{
			"jane.admin@example.com",
			"alice@example.com",
			"bob@example.com",
			"198.51.100.7",
			"supersecret",
			"supersecrettoken",
			"urlsecret",
			"abcdefghijklmnop",
			"123456789",
		} {
			if strings.Contains(out, leak) {
				t.Fatalf("%s formatter leaked %q: %s", name, leak, out)
			}
		}
	}
}

func eventContains(e siem.Event, needle string) bool {
	if strings.Contains(e.Action, needle) ||
		strings.Contains(e.Actor, needle) ||
		strings.Contains(e.Target, needle) ||
		strings.Contains(e.Outcome, needle) ||
		strings.Contains(e.Message, needle) {
		return true
	}
	for k, v := range e.Attributes {
		if strings.Contains(k, needle) || strings.Contains(v, needle) {
			return true
		}
	}
	return false
}

func TestAuditSeverityFailureWarns(t *testing.T) {
	ev := audit.Event{Action: "login", Data: map[string]any{"outcome": "failure"}}
	if got := auditToSIEM("t", ev, redactionSet(nil), false); got.Severity != siem.SeverityWarning {
		t.Fatalf("failed outcome should warn, got %v", got.Severity)
	}
}

func TestSignalToSIEM(t *testing.T) {
	sig := incident.Signal{
		TenantID: "t1", Plane: "threat", Kind: "ioc.botnet_c2",
		Severity: incident.SeverityCritical, Title: "C2 beacon", Summary: "details",
		Target: "203.0.113.7", Prefix: "203.0.113.0/24",
		Attributes: map[string]string{"intel.source": "feodo"},
		OccurredAt: time.Now(),
	}
	got := signalToSIEM(sig)
	if got.Category != siem.CategoryThreat || got.Severity != siem.SeverityCritical {
		t.Fatalf("threat category/severity: %+v", got)
	}
	if got.Action != "ioc.botnet_c2" || got.Target != "203.0.113.7" || got.Message != "C2 beacon" {
		t.Fatalf("core: %+v", got)
	}
	if got.Attributes["plane"] != "threat" || got.Attributes["prefix"] != "203.0.113.0/24" ||
		got.Attributes["summary"] != "details" || got.Attributes["intel.source"] != "feodo" {
		t.Fatalf("attrs: %v", got.Attributes)
	}

	sig.Plane = "change"
	if got := signalToSIEM(sig); got.Category != siem.CategoryChange {
		t.Fatalf("change plane → configuration category, got %v", got.Category)
	}
}

func TestThreatSIEMSecretFloorKeepsTenantScope(t *testing.T) {
	sig := incident.Signal{
		TenantID: "tenant-a", Plane: "threat", Kind: "ioc.token=supersecret",
		Title:   "beacon Authorization: Bearer abcdefghijklmnop",
		Summary: "reset token=supersecret",
		Target:  "https://user:password@host.example.test/path?token=supersecret",
		Prefix:  "203.0.113.0/24",
		Attributes: map[string]string{
			"password": "plain-password", "note": "token=supersecret",
			"token=supersecret": "untrusted-key",
		},
		OccurredAt: time.Now(),
	}
	got := signalToSIEM(sig)
	if got.TenantID != "tenant-a" || got.Attributes["password"] != "[redacted]" || got.Attributes["prefix"] != sig.Prefix {
		t.Fatalf("tenant, key floor or useful prefix changed: %+v", got)
	}
	for _, leak := range []string{"supersecret", "abcdefghijklmnop", "plain-password", "user:password"} {
		if eventContains(got, leak) {
			t.Fatalf("canonical threat event leaked %q: %+v", leak, got)
		}
	}
	for _, format := range []string{"syslog", "cef", "ecs", "otlp"} {
		formatter, ok := siem.NewFormatter(format)
		if !ok {
			t.Fatalf("SIEM formatter %s unavailable", format)
		}
		payload := string(formatter.Format(got))
		for _, leak := range []string{"supersecret", "abcdefghijklmnop", "plain-password", "user:password"} {
			if strings.Contains(payload, leak) {
				t.Fatalf("%s payload leaked %q: %s", format, leak, payload)
			}
		}
	}
	other := signalToSIEM(incident.Signal{TenantID: "tenant-b", Plane: "threat", Kind: "ioc.clean", Title: "clean"})
	if other.TenantID != "tenant-b" || other.Message != "clean" || eventContains(other, "supersecret") {
		t.Fatalf("neighboring tenant received first signal: %+v", other)
	}
}

func TestSignalSeverityMapping(t *testing.T) {
	cases := map[incident.Severity]siem.Severity{
		incident.SeverityCritical: siem.SeverityCritical,
		incident.SeverityWarning:  siem.SeverityWarning,
		incident.SeverityInfo:     siem.SeverityInfo,
		incident.Severity("???"):  siem.SeverityInfo,
	}
	for in, want := range cases {
		if got := siemSeverity(in); got != want {
			t.Fatalf("siemSeverity(%q)=%q want %q", in, got, want)
		}
	}
}

func TestStringifyAny(t *testing.T) {
	if stringifyAny(nil) != "" || stringifyAny("x") != "x" || stringifyAny(true) != "true" {
		t.Fatal("scalar stringify")
	}
	if stringifyAny(float64(2.5)) != "2.5" {
		t.Fatal("float stringify")
	}
	if got := stringifyAny(map[string]any{"a": 1}); got == "" {
		t.Fatal("composite should json-encode")
	}
}

func TestBuildSIEMGating(t *testing.T) {
	log := testLog()
	if _, ok := BuildSIEM(nil, log); ok {
		t.Fatal("nil config must disable")
	}
	if _, ok := BuildSIEM(&config.Config{SIEMEnabled: false}, log); ok {
		t.Fatal("disabled must not build")
	}
	if _, ok := BuildSIEM(&config.Config{SIEMEnabled: true, SIEMEndpoint: ""}, log); ok {
		t.Fatal("missing endpoint must not build")
	}
	if _, ok := BuildSIEM(&config.Config{SIEMEnabled: true, SIEMEndpoint: "http://x"}, log); ok {
		t.Fatal("non-HTTPS endpoint must not build")
	}
	if fw, ok := BuildSIEM(&config.Config{SIEMEnabled: true, SIEMEndpoint: "http://127.0.0.1:18080"}, log); !ok || fw == nil {
		t.Fatal("loopback http SIEM fixture should build")
	}
	if _, ok := BuildSIEM(&config.Config{SIEMEnabled: true, SIEMEndpoint: "https://x", SIEMFormat: "bogus"}, log); ok {
		t.Fatal("unknown format must not build")
	}
	fw, ok := BuildSIEM(&config.Config{
		SIEMEnabled: true, SIEMEndpoint: "https://hec.example", SIEMPreset: "splunk",
	}, log)
	if !ok || fw == nil {
		t.Fatal("valid config should build forwarder")
	}
}

func TestBuildSIEMPrivateCARequiresExplicitTrust(t *testing.T) {
	var delivered atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Splunk fixture-token" {
			t.Errorf("unexpected SIEM authorization header")
		}
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	caFile := filepath.Join(t.TempDir(), "siem-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{SIEMEnabled: true, SIEMEndpoint: server.URL, SIEMPreset: "splunk", SIEMToken: "fixture-token"}
	event := siem.Event{TenantID: "tenant-a", Category: siem.CategoryThreat, Action: "fixture"}
	withoutCA, ok := BuildSIEM(cfg, testLog())
	if !ok {
		t.Fatal("private CA fixture should build before delivery")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if err := withoutCA.Deliver(ctx, event); err == nil {
		t.Fatal("private CA destination was trusted without its explicit bundle")
	}
	if delivered.Load() != 0 {
		t.Fatal("untrusted SIEM received an event")
	}
	cfg.SIEMCAFile = caFile
	withCA, ok := BuildSIEM(cfg, testLog())
	if !ok {
		t.Fatal("valid SIEM CA bundle should build")
	}
	if err := withCA.Deliver(t.Context(), event); err != nil {
		t.Fatalf("private CA SIEM delivery failed: %v", err)
	}
	if delivered.Load() != 1 {
		t.Fatalf("delivered %d events, want one", delivered.Load())
	}
	cfg.SIEMCAFile = filepath.Join(t.TempDir(), "missing.pem")
	if _, ok := BuildSIEM(cfg, testLog()); ok {
		t.Fatal("unreadable SIEM CA bundle must disable export")
	}
	cfg.SIEMCAFile = caFile
	cfg.SIEMEndpoint = "http://127.0.0.1:18080"
	if _, ok := BuildSIEM(cfg, testLog()); ok {
		t.Fatal("SIEM CA bundle must not silently be ignored on plaintext loopback")
	}
}
