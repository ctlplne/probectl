// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package siem

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// signedSyslogTestStore models the atomic replay contract for receiver unit
// tests. Product memory stores intentionally do not implement that contract:
// they cannot reject a replay after restart or across control-plane replicas.
type signedSyslogTestStore struct {
	*MemorySyslogStore
	mu   sync.Mutex
	used map[string]bool
}

func newSignedSyslogTestStore(maxPerTenant int) *signedSyslogTestStore {
	return &signedSyslogTestStore{MemorySyslogStore: newMemorySyslogStore(maxPerTenant), used: map[string]bool{}}
}

func (s *signedSyslogTestStore) RecordSignedSyslog(ctx context.Context, ev SyslogEvent, nonce string, _ time.Time) (SyslogEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := ev.TenantID + "|" + ev.SourceName + "|" + nonce
	if s.used[key] {
		return SyslogEvent{}, ErrSyslogReplay
	}
	stored, err := s.RecordSyslog(ctx, ev)
	if err == nil {
		s.used[key] = true
	}
	return stored, err
}

func (s *signedSyslogTestStore) PruneSyslogReplays(context.Context, string) error { return nil }

func sampleEvent() Event {
	return Event{
		Time:     time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC),
		TenantID: "t1",
		Category: CategoryThreat,
		Action:   "ioc.botnet_c2",
		Severity: SeverityCritical,
		Actor:    "threat-engine",
		Target:   "203.0.113.7",
		Outcome:  "success",
		Message:  "C2 beacon to known botnet",
		Attributes: map[string]string{
			"ioc.source": "feodo",
			"confidence": "90",
		},
	}
}

func TestNewFormatterUnknown(t *testing.T) {
	if _, ok := NewFormatter("nope"); ok {
		t.Fatal("expected unknown formatter to be rejected")
	}
	for _, name := range []string{"syslog", "CEF", " ecs ", "otlp"} {
		if _, ok := NewFormatter(name); !ok {
			t.Fatalf("formatter %q should be known", name)
		}
	}
}

func TestSyslogFormat(t *testing.T) {
	out := string(syslogFormatter{}.Format(sampleEvent()))
	// PRI = facility(13)*8 + severity(critical=2) = 106.
	if !strings.HasPrefix(out, "<106>1 2026-06-02T12:00:00Z probectl probectl - ioc.botnet_c2 [probectl@32473 ") {
		t.Fatalf("unexpected syslog header: %s", out)
	}
	for _, want := range []string{
		`tenant="t1"`, `category="threat"`, `actor="threat-engine"`,
		`target="203.0.113.7"`, `outcome="success"`, `confidence="90"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("syslog missing %s in:\n%s", want, out)
		}
	}
	if !strings.HasSuffix(out, "C2 beacon to known botnet") {
		t.Fatalf("syslog should end with message: %s", out)
	}
}

func TestSyslogEscapesStructuredData(t *testing.T) {
	e := sampleEvent()
	e.Attributes = map[string]string{"k": `a"b\c]d`}
	out := string(syslogFormatter{}.Format(e))
	if !strings.Contains(out, `k="a\"b\\c\]d"`) {
		t.Fatalf("syslog SD value not escaped: %s", out)
	}
}

func TestSeverityMappingsCoverAllLevels(t *testing.T) {
	cases := []struct {
		severity Severity
		cef      int
		syslog   int
		otlp     int
	}{
		{SeverityCritical, 9, 2, 21},
		{SeverityWarning, 6, 4, 13},
		{SeverityInfo, 3, 6, 9},
		{"unknown", 3, 6, 9},
	}
	for _, tt := range cases {
		if got := tt.severity.cef(); got != tt.cef {
			t.Fatalf("%s cef = %d, want %d", tt.severity, got, tt.cef)
		}
		if got := tt.severity.syslog(); got != tt.syslog {
			t.Fatalf("%s syslog = %d, want %d", tt.severity, got, tt.syslog)
		}
		if got := tt.severity.otlpNumber(); got != tt.otlp {
			t.Fatalf("%s otlp = %d, want %d", tt.severity, got, tt.otlp)
		}
	}
}

func TestFormatterMetadataAndEmptyBranches(t *testing.T) {
	formatters := []Formatter{
		syslogFormatter{},
		cefFormatter{},
		ecsFormatter{},
		otlpFormatter{},
	}
	for _, formatter := range formatters {
		if formatter.Name() == "" || formatter.ContentType() == "" {
			t.Fatalf("%T missing name/content-type", formatter)
		}
	}
	if got := sanitizeSDName(`bad name="x"]`); strings.ContainsAny(got, ` ="[]`) {
		t.Fatalf("sanitizeSDName left structured-data special chars: %q", got)
	}
	if got := sanitizeSDName(""); got != "k" {
		t.Fatalf("empty SD name = %q, want k", got)
	}
	if got := cefExtKey("bad key=value"); got != "bad_key_value" {
		t.Fatalf("cef ext key = %q", got)
	}
	var b strings.Builder
	writeCEF(&b, "empty", "")
	if b.Len() != 0 {
		t.Fatalf("empty CEF extension value should not emit, got %q", b.String())
	}
	if got := string(cefFormatter{}.Format(Event{})); !strings.Contains(got, "|-|") {
		t.Fatalf("empty CEF event should use dash defaults: %q", got)
	}
}

func TestCEFFormat(t *testing.T) {
	out := string(cefFormatter{}.Format(sampleEvent()))
	if !strings.HasPrefix(out, "CEF:0|probectl|probectl|1.0|ioc.botnet_c2|C2 beacon to known botnet|9|") {
		t.Fatalf("unexpected CEF header: %s", out)
	}
	for _, want := range []string{"cs1=t1", "cs1Label=tenant", "suser=threat-engine", "dst=203.0.113.7", "cat=threat", "confidence=90"} {
		if !strings.Contains(out, want) {
			t.Fatalf("CEF missing %s in:\n%s", want, out)
		}
	}
}

func TestCEFEscaping(t *testing.T) {
	e := sampleEvent()
	e.Action = "a|b"                             // header pipe must be escaped
	e.Attributes = map[string]string{"k": "x=y"} // ext '=' must be escaped
	out := string(cefFormatter{}.Format(e))
	if !strings.Contains(out, `|a\|b|`) {
		t.Fatalf("CEF header pipe not escaped: %s", out)
	}
	if !strings.Contains(out, `k=x\=y`) {
		t.Fatalf("CEF ext '=' not escaped: %s", out)
	}
}

func TestECSFormat(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(ecsFormatter{}.Format(sampleEvent()), &doc); err != nil {
		t.Fatalf("ecs not valid json: %v", err)
	}
	if doc["@timestamp"] != "2026-06-02T12:00:00Z" {
		t.Fatalf("ecs timestamp: %v", doc["@timestamp"])
	}
	ev := doc["event"].(map[string]any)
	if ev["kind"] != "alert" { // threat → alert
		t.Fatalf("ecs threat kind should be alert, got %v", ev["kind"])
	}
	if cats := ev["category"].([]any); cats[0] != "threat" {
		t.Fatalf("ecs category: %v", cats)
	}
	if ev["action"] != "ioc.botnet_c2" || ev["outcome"] != "success" {
		t.Fatalf("ecs event fields: %v", ev)
	}
	if org := doc["organization"].(map[string]any); org["id"] != "t1" {
		t.Fatalf("ecs org id should carry tenant: %v", org)
	}
	if user := doc["user"].(map[string]any); user["name"] != "threat-engine" {
		t.Fatalf("ecs user: %v", user)
	}
}

func TestECSLabelKeyStripsDots(t *testing.T) {
	var doc map[string]any
	_ = json.Unmarshal(ecsFormatter{}.Format(sampleEvent()), &doc)
	labels := doc["labels"].(map[string]any)
	if _, ok := labels["ioc_source"]; !ok {
		t.Fatalf("ecs label dot should become underscore: %v", labels)
	}
}

func TestOTLPFormat(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(otlpFormatter{}.Format(sampleEvent()), &doc); err != nil {
		t.Fatalf("otlp not valid json: %v", err)
	}
	rl := doc["resourceLogs"].([]any)[0].(map[string]any)
	res := rl["resource"].(map[string]any)["attributes"].([]any)
	if !otlpHasAttr(res, "probectl.tenant_id", "t1") {
		t.Fatalf("otlp resource missing tenant attr: %v", res)
	}
	rec := rl["scopeLogs"].([]any)[0].(map[string]any)["logRecords"].([]any)[0].(map[string]any)
	if rec["severityNumber"].(float64) != 21 || rec["severityText"] != "CRITICAL" {
		t.Fatalf("otlp severity: %v / %v", rec["severityNumber"], rec["severityText"])
	}
	if body := rec["body"].(map[string]any); body["stringValue"] != "C2 beacon to known botnet" {
		t.Fatalf("otlp body: %v", body)
	}
	if !otlpHasAttr(rec["attributes"].([]any), "event.action", "ioc.botnet_c2") {
		t.Fatalf("otlp record missing event.action: %v", rec["attributes"])
	}
	if ts, _ := rec["timeUnixNano"].(string); ts == "" {
		t.Fatalf("otlp timeUnixNano should be a string: %v", rec["timeUnixNano"])
	}
}

func otlpHasAttr(attrs []any, key, val string) bool {
	for _, a := range attrs {
		m := a.(map[string]any)
		if m["key"] == key && m["value"].(map[string]any)["stringValue"] == val {
			return true
		}
	}
	return false
}

func TestEventDefaults(t *testing.T) {
	e := Event{Category: CategoryAudit, Action: "x.y"}
	if e.time().IsZero() {
		t.Fatal("zero time should default to now")
	}
	if e.message() != "audit x.y" {
		t.Fatalf("default message: %q", e.message())
	}
}

func TestPreset(t *testing.T) {
	if p, ok := ParsePreset("SPLUNK"); !ok || p != PresetSplunk {
		t.Fatalf("parse splunk: %v %v", p, ok)
	}
	if _, ok := ParsePreset("nope"); ok {
		t.Fatal("unknown preset should reject")
	}
	if PresetElastic.DefaultFormat() != "ecs" || PresetChronicle.DefaultFormat() != "otlp" || PresetSplunk.DefaultFormat() != "cef" {
		t.Fatal("preset default formats wrong")
	}
	for preset, want := range map[Preset]string{
		PresetGeneric:   "Bearer tok",
		PresetSentinel:  "Bearer tok",
		PresetChronicle: "Bearer tok",
	} {
		name, got := preset.authHeader("tok", AuthSchemeDefault)
		if name != "Authorization" || got != want {
			t.Fatalf("%s auth = %q/%q, want Authorization/%q", preset, name, got, want)
		}
	}
	name, value := PresetGeneric.authHeader("", AuthSchemeDefault)
	if name != "" || value != "" {
		t.Fatalf("empty token should not set auth header, got %q/%q", name, value)
	}
}

func TestSyslogIngestReplaysRFC5424AndRFC3164PerTenant(t *testing.T) {
	now := time.Date(2026, 6, 30, 13, 0, 0, 0, time.UTC)
	store := newSignedSyslogTestStore(10)
	receiver, err := NewSyslogReceiver(SyslogReceiverConfig{
		TenantID: "tenant-a",
		Now:      func() time.Time { return now },
		Sources: []SyslogSource{
			{
				Name:       "edge-fw",
				Address:    "192.0.2.10",
				HMACSecret: "edge-secret",
			},
			{
				Name:             "access-switch",
				Address:          "198.51.100.3",
				TLSClientSubject: "CN=access-switch",
			},
		},
	}, store)
	if err != nil {
		t.Fatal(err)
	}

	rfc5424 := []byte(`<34>1 2026-06-30T13:00:00Z edge-1 firewall 731 link_down [probectlSrc@32473 ifIndex="7" role="wan"] uplink down on Gi0/1`)
	event, err := receiver.Record(context.Background(), SyslogEnvelope{
		Line:          rfc5424,
		SourceAddress: "192.0.2.10:6514",
		Signature:     syslogSignature("edge-secret", "tenant-a", "edge-fw", rfc5424, now, "00000000000000000000000000000001"),
		ReceivedAt:    now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.TenantID != "tenant-a" || event.Source != SourceSyslog || event.SourceName != "edge-fw" {
		t.Fatalf("tenant/source stamping failed: %+v", event)
	}
	if event.Format != "rfc5424" || event.Facility != 4 || event.Severity != 2 {
		t.Fatalf("rfc5424 pri normalization failed: %+v", event)
	}
	if event.Hostname != "edge-1" || event.AppName != "firewall" || event.ProcID != "731" || event.MsgID != "link_down" {
		t.Fatalf("rfc5424 header normalization failed: %+v", event)
	}
	if event.StructuredData == "" || event.Message != "uplink down on Gi0/1" {
		t.Fatalf("rfc5424 body normalization failed: %+v", event)
	}
	if event.AuthMethod != "hmac-sha256-v2" || event.Provenance["auth.method"] != "hmac-sha256-v2" {
		t.Fatalf("signature provenance missing: %+v", event)
	}

	rfc3164 := []byte(`<13>Jun 30 13:00:00 access-1 snmpd[123]: linkUp ifIndex=7`)
	event, err = receiver.Record(context.Background(), SyslogEnvelope{
		Line:             rfc3164,
		SourceAddress:    "198.51.100.3:6514",
		TLSClientSubject: "CN=access-switch",
		ReceivedAt:       now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.Format != "rfc3164" || event.Facility != 1 || event.Severity != 5 {
		t.Fatalf("rfc3164 pri normalization failed: %+v", event)
	}
	if event.Timestamp.Year() != 2026 || event.Hostname != "access-1" || event.AppName != "snmpd" || event.ProcID != "123" {
		t.Fatalf("rfc3164 header normalization failed: %+v", event)
	}
	if event.AuthMethod != "tls-client-cert" || event.AuthPrincipal != "CN=access-switch" {
		t.Fatalf("tls provenance missing: %+v", event)
	}

	if got := len(store.listSyslogEvents("tenant-a")); got != 2 {
		t.Fatalf("tenant-a syslog rows = %d, want 2", got)
	}
	if got := len(store.listSyslogEvents("tenant-b")); got != 0 {
		t.Fatalf("tenant-b syslog rows = %d, want 0", got)
	}
}

func TestSyslogIngestSignatureAndRateLimit(t *testing.T) {
	now := time.Date(2026, 6, 30, 13, 0, 0, 0, time.UTC)
	line := []byte(`<34>1 2026-06-30T13:00:00Z edge-1 firewall - link_down - first`)

	unsignedStore := newSignedSyslogTestStore(10)
	unsigned, err := NewSyslogReceiver(SyslogReceiverConfig{
		TenantID: "tenant-a",
		Now:      func() time.Time { return now },
		Sources:  []SyslogSource{{Name: "edge-fw", HMACSecret: "edge-secret"}},
	}, unsignedStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unsigned.Record(context.Background(), SyslogEnvelope{Line: line, Signature: "sha256=00", ReceivedAt: now}); !errors.Is(err, ErrSyslogUnauthenticated) {
		t.Fatalf("forged signature err = %v, want unauthenticated", err)
	}
	if got := len(unsignedStore.listSyslogEvents("tenant-a")); got != 0 {
		t.Fatalf("forged syslog stored %d rows", got)
	}

	store := newSignedSyslogTestStore(10)
	receiver, err := NewSyslogReceiver(SyslogReceiverConfig{
		TenantID: "tenant-a",
		Now:      func() time.Time { return now },
		Sources: []SyslogSource{{
			Name:            "edge-fw",
			HMACSecret:      "edge-secret",
			RateLimit:       2,
			RateLimitWindow: time.Hour,
		}},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := receiver.Record(context.Background(), SyslogEnvelope{
			Line:       line,
			Signature:  syslogSignature("edge-secret", "tenant-a", "edge-fw", line, now, fmt.Sprintf("%032x", i+1)),
			ReceivedAt: now.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("accepted syslog %d: %v", i, err)
		}
	}
	if _, err := receiver.Record(context.Background(), SyslogEnvelope{
		Line:       line,
		Signature:  syslogSignature("edge-secret", "tenant-a", "edge-fw", line, now, "00000000000000000000000000000003"),
		ReceivedAt: now.Add(2 * time.Second),
	}); !errors.Is(err, ErrSyslogRateLimited) {
		t.Fatalf("third syslog err = %v, want rate limited", err)
	}
	if got := len(store.listSyslogEvents("tenant-a")); got != 2 {
		t.Fatalf("rate limited store rows = %d, want 2", got)
	}
}

func TestSyslogIngestRejectsMalformedAndPlainListener(t *testing.T) {
	now := time.Date(2026, 6, 30, 13, 0, 0, 0, time.UTC)
	store := newSignedSyslogTestStore(10)
	receiver, err := NewSyslogReceiver(SyslogReceiverConfig{
		TenantID:     "tenant-a",
		Now:          func() time.Time { return now },
		MaxLineBytes: 32,
		Sources:      []SyslogSource{{Name: "edge-fw", HMACSecret: "edge-secret"}},
	}, store)
	if err != nil {
		t.Fatal(err)
	}

	malformed := []byte(`<999>1 2026-06-30T13:00:00Z edge app - msg - bad`)
	if _, err := receiver.Record(context.Background(), SyslogEnvelope{
		Line:      malformed,
		Signature: syslogSignature("edge-secret", "tenant-a", "edge-fw", malformed, now, "00000000000000000000000000000001"),
	}); !errors.Is(err, ErrSyslogParse) {
		t.Fatalf("malformed pri err = %v, want parse", err)
	}
	oversized := []byte(`<34>1 2026-06-30T13:00:00Z edge app - msg - too-long`)
	if _, err := receiver.Record(context.Background(), SyslogEnvelope{
		Line:      oversized,
		Signature: syslogSignature("edge-secret", "tenant-a", "edge-fw", oversized, now, "00000000000000000000000000000002"),
	}); !errors.Is(err, ErrSyslogParse) {
		t.Fatalf("oversized err = %v, want parse", err)
	}
	if got := len(store.listSyslogEvents("tenant-a")); got != 0 {
		t.Fatalf("malformed syslog stored %d rows", got)
	}
	if err := receiver.ListenTLS(context.Background(), "127.0.0.1:0", nil); err == nil || !strings.Contains(err.Error(), "TLS config required") {
		t.Fatalf("nil TLS config should fail closed, got %v", err)
	}
	if _, err := NewSyslogReceiver(SyslogReceiverConfig{
		TenantID: "tenant-a",
		Sources:  []SyslogSource{{Name: "plain-source"}},
	}, newMemorySyslogStore(1)); err == nil {
		t.Fatal("source without signature or TLS client subject should fail closed")
	}
}

func TestSyslogLiveConnectionSurfacesSafeBoundedHealth(t *testing.T) {
	now := time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)
	var logs bytes.Buffer
	var storeCalls int
	store := syslogStoreFunc(func(_ context.Context, event SyslogEvent) (SyslogEvent, error) {
		storeCalls++
		if strings.Contains(event.Message, "persist-private-body") {
			return SyslogEvent{}, errors.New("db-password=store-secret signature=private")
		}
		return event, nil
	})
	receiver, err := NewSyslogReceiver(SyslogReceiverConfig{
		TenantID: "tenant-a",
		Now:      func() time.Time { return now },
		Log:      slog.New(slog.NewJSONHandler(&logs, nil)),
		Sources: []SyslogSource{{
			Name:             "edge-fw",
			TLSClientSubject: "CN=edge-fw",
			RateLimit:        2,
			RateLimitWindow:  time.Hour,
		}},
	}, store)
	if err != nil {
		t.Fatal(err)
	}

	valid := `<34>1 2026-07-26T12:00:00Z edge firewall - live - accepted-private-body`
	consumeSyslogTestConnection(t, receiver, "CN=wrong-private-subject", valid, valid)
	consumeSyslogTestConnection(
		t,
		receiver,
		"CN=edge-fw",
		`<999>1 2026-07-26T12:00:00Z edge firewall - live - malformed-private-body`,
		valid,
		`<34>1 2026-07-26T12:00:00Z edge firewall - live - persist-private-body`,
		`<34>1 2026-07-26T12:00:00Z edge firewall - live - limited-private-body`,
		`<34>1 2026-07-26T12:00:00Z edge firewall - live - quota-private-body`,
	)

	got := receiver.healthSnapshot()
	if got.Accepted != 2 || got.Rejected != 2 || got.ParseFailed != 1 ||
		got.RateLimited != 1 || got.PersistenceFailed != 1 {
		t.Fatalf("live syslog health = %+v", got)
	}
	if storeCalls != 3 {
		t.Fatalf("store calls = %d, want 3 (two accepted + persistence failure)", storeCalls)
	}

	text := logs.String()
	for _, want := range []string{
		`"tenant_id":"tenant-a"`,
		`"listener":"syslog"`,
		`"error_class":"rejected"`,
		`"error_class":"parse_failed"`,
		`"error_class":"rate_limited"`,
		`"error_class":"persistence_failed"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("safe syslog log missing %q:\n%s", want, text)
		}
	}
	if got := strings.Count(text, `"error_class":"rejected"`); got != 1 {
		t.Fatalf("rejected warning count = %d, want 1 bounded warning:\n%s", got, text)
	}
	for _, forbidden := range []string{
		"wrong-private-subject",
		"accepted-private-body",
		"malformed-private-body",
		"persist-private-body",
		"limited-private-body",
		"store-secret",
		"signature=private",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("syslog log leaked %q:\n%s", forbidden, text)
		}
	}
}

func consumeSyslogTestConnection(t *testing.T, receiver *SyslogReceiver, subject string, lines ...string) {
	t.Helper()
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		receiver.consumeConn(context.Background(), server, subject)
		_ = server.Close()
		close(done)
	}()
	for _, line := range lines {
		if _, err := io.WriteString(client, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	<-done
}

type syslogStoreFunc func(context.Context, SyslogEvent) (SyslogEvent, error)

func (f syslogStoreFunc) RecordSyslog(ctx context.Context, event SyslogEvent) (SyslogEvent, error) {
	return f(ctx, event)
}

func TestSyslogParserEdgeCasesAndMemoryStoreBounds(t *testing.T) {
	now := time.Date(2026, 6, 30, 13, 0, 0, 0, time.UTC)
	for _, line := range [][]byte{
		[]byte(`<14>1 not-a-time host app proc msgid - bad timestamp`),
		[]byte(`<14>1 2026-06-30T13:00:00Z host app proc msgid [bad`),
		[]byte(`<14>Jun 30 13:00:00    `),
		[]byte(`<14>bad`),
	} {
		if _, err := parseSyslog(line, now); err == nil {
			t.Fatalf("parseSyslog(%q) unexpectedly succeeded", line)
		}
	}

	store := newMemorySyslogStore(1)
	first, err := store.RecordSyslog(context.Background(), SyslogEvent{TenantID: "tenant-a", Message: "first", Fingerprint: "first"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.RecordSyslog(context.Background(), SyslogEvent{TenantID: "tenant-a", Message: "second", Fingerprint: "second", Provenance: map[string]string{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	rows := store.listSyslogEvents("tenant-a")
	if len(rows) != 1 || rows[0].ID != second.ID || rows[0].ID == first.ID {
		t.Fatalf("bounded store should retain only newest row: %+v", rows)
	}
	rows[0].Provenance["k"] = "mutated"
	if got := store.listSyslogEvents("tenant-a")[0].Provenance["k"]; got == "mutated" {
		t.Fatal("ListSyslogEvents must return defensive provenance copies")
	}
}

// fakeDoer captures the last request and returns a canned status.
type fakeDoer struct {
	last   *http.Request
	body   string
	status int
}

func (f *fakeDoer) Do(req *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(req.Body)
	f.last = req
	f.body = string(b)
	st := f.status
	if st == 0 {
		st = 200
	}
	return &http.Response{StatusCode: st, Body: io.NopCloser(strings.NewReader("ok"))}, nil
}

func TestHTTPSenderHeadersAndAuth(t *testing.T) {
	fd := &fakeDoer{}
	s := NewHTTPSender(PresetSplunk, "https://hec.example/services/collector", "tok123", AuthSchemeDefault, "application/json", fd)
	if err := s.Send(context.Background(), []byte("payload")); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got := fd.last.Header.Get("Authorization"); got != "Splunk tok123" {
		t.Fatalf("splunk auth header: %q", got)
	}
	if fd.last.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("content-type: %q", fd.last.Header.Get("Content-Type"))
	}
	if fd.body != "payload" {
		t.Fatalf("body: %q", fd.body)
	}
}

func TestHTTPSenderElasticAuthAndNon2xx(t *testing.T) {
	fd := &fakeDoer{status: 503}
	s := NewHTTPSender(PresetElastic, "https://es.example/_bulk", "apikey", AuthSchemeDefault, "application/json", fd)
	err := s.Send(context.Background(), []byte("x"))
	if err == nil {
		t.Fatal("non-2xx should error (so the forwarder retries)")
	}
	if got := fd.last.Header.Get("Authorization"); got != "ApiKey apikey" {
		t.Fatalf("elastic auth header: %q", got)
	}
}

// funcSender adapts a func to a Sender.
type funcSender func(ctx context.Context, payload []byte) error

func (f funcSender) Send(ctx context.Context, payload []byte) error { return f(ctx, payload) }

func TestForwarderDeliverRetriesUntilSuccess(t *testing.T) {
	var calls int32
	s := funcSender(func(_ context.Context, _ []byte) error {
		if atomic.AddInt32(&calls, 1) < 3 {
			return errors.New("transient")
		}
		return nil
	})
	fw := NewForwarder(cefFormatter{}, s, Config{RetryBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond}, nil)
	if err := fw.Deliver(context.Background(), sampleEvent()); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if st := fw.Stats(); st.Delivered != 1 || st.Retried < 2 {
		t.Fatalf("stats after retry: %+v", st)
	}
}

func TestForwarderDeliverCancelDoesNotClaimDelivery(t *testing.T) {
	s := funcSender(func(_ context.Context, _ []byte) error { return errors.New("always fails") })
	fw := NewForwarder(cefFormatter{}, s, Config{RetryBackoff: 5 * time.Millisecond}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(15 * time.Millisecond); cancel() }()
	err := fw.Deliver(ctx, sampleEvent())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancel error, got %v", err)
	}
	if fw.Stats().Delivered != 0 {
		t.Fatal("a never-acked event must not count as delivered (cursor must not advance)")
	}
}

// TestForwarderBackpressureNoDrop is the core S32 guarantee: a slow/flaky sink
// must not drop events. With a tiny buffer and a flaky sender, every enqueued
// event must still arrive exactly once.
func TestForwarderBackpressureNoDrop(t *testing.T) {
	const n = 200
	var mu sync.Mutex
	seen := map[string]int{}
	var flip int32
	s := funcSender(func(_ context.Context, payload []byte) error {
		// Fail every other call to exercise retry under backpressure.
		if atomic.AddInt32(&flip, 1)%2 == 0 {
			return errors.New("flaky")
		}
		mu.Lock()
		seen[string(payload)]++
		mu.Unlock()
		return nil
	})
	fw := NewForwarder(otlpFormatter{}, s, Config{BufferSize: 4, RetryBackoff: time.Millisecond, MaxBackoff: time.Millisecond}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = fw.Run(ctx); close(done) }()

	for i := 0; i < n; i++ {
		e := sampleEvent()
		e.Target = fmt.Sprintf("host-%d", i) // make each payload unique
		if err := fw.Enqueue(ctx, e); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	deadline := time.After(5 * time.Second)
	for fw.Stats().Delivered < n {
		select {
		case <-deadline:
			t.Fatalf("timeout: delivered %d/%d", fw.Stats().Delivered, n)
		case <-time.After(2 * time.Millisecond):
		}
	}
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != n {
		t.Fatalf("expected %d distinct events delivered, got %d (drops!)", n, len(seen))
	}
	for k, c := range seen {
		if c != 1 {
			t.Fatalf("event %q delivered %d times (want exactly once)", k, c)
		}
	}
}

func TestForwarderEnqueueCancel(t *testing.T) {
	fw := NewForwarder(cefFormatter{}, funcSender(func(context.Context, []byte) error { return nil }), Config{BufferSize: 1}, nil)
	// Fill the buffer (no Run draining), then a second Enqueue blocks until cancel.
	_ = fw.Enqueue(context.Background(), sampleEvent())
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(10 * time.Millisecond); cancel() }()
	if err := fw.Enqueue(ctx, sampleEvent()); !errors.Is(err, context.Canceled) {
		t.Fatalf("blocked enqueue should return cancel, got %v", err)
	}
}

// TestSyslogLiveHMACSourceAuthenticatesOverStream proves AUD-17: an hmac_secret
// source framing each line as "v2=<unix>:<nonce>:<hmac> <line>" authenticates over the
// live listener (the stream had never populated the signature, so HMAC sources
// could never authenticate). A line signed with the wrong secret is refused.
func TestSyslogLiveHMACSourceAuthenticatesOverStream(t *testing.T) {
	now := time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)
	store := newSignedSyslogTestStore(10)
	const secret = "s3cr3t-hmac-key"
	line := `<34>1 2026-07-26T12:00:00Z edge firewall - live - signed-over-stream`
	receiver, err := NewSyslogReceiver(SyslogReceiverConfig{
		TenantID:     "tenant-a",
		Now:          func() time.Time { return now },
		Log:          slog.New(slog.NewJSONHandler(io.Discard, nil)),
		MaxLineBytes: len(line),
		Sources: []SyslogSource{{
			Name: "fw-hmac", HMACSecret: secret, RateLimit: 10, RateLimitWindow: time.Hour,
		}},
	}, store)
	if err != nil {
		t.Fatal(err)
	}

	framed := syslogSignature(secret, "tenant-a", "fw-hmac", []byte(line), now, "00000000000000000000000000000001") + " " + line
	consumeSyslogTestConnection(t, receiver, "", framed)
	stored := store.listSyslogEvents("tenant-a")
	if len(stored) != 1 {
		t.Fatalf("an HMAC-signed line over the live stream was not accepted (AUD-17): stored %d events", len(stored))
	}
	if stored[0].AuthMethod != "hmac-sha256-v2" {
		t.Fatalf("auth method = %q, want hmac-sha256-v2", stored[0].AuthMethod)
	}

	forged := syslogSignature("wrong-secret", "tenant-a", "fw-hmac", []byte(line), now, "00000000000000000000000000000002") + " " + line
	consumeSyslogTestConnection(t, receiver, "", forged)
	if got := len(store.listSyslogEvents("tenant-a")); got != 1 {
		t.Fatalf("a line signed with the wrong secret changed stored rows: %d", got)
	}
}

func TestSyslogSignedFrameFreshnessReplayAndTenantScope(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	const secret = "test-signed-syslog-secret"
	const nonce = "0123456789abcdef0123456789abcdef"
	line := []byte(`<34>1 2026-12-06T10:00:00Z edge firewall - link - down`)
	store := newSignedSyslogTestStore(10)
	cfg := SyslogReceiverConfig{Now: func() time.Time { return now }, Sources: []SyslogSource{
		{Name: "edge", TenantID: "tenant-a", Address: "192.0.2.1", HMACSecret: secret},
		{Name: "edge", TenantID: "tenant-b", Address: "192.0.2.2", HMACSecret: secret},
	}}
	r, err := NewSyslogReceiver(cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	env := SyslogEnvelope{Line: line, SourceAddress: "192.0.2.1:6514", ReceivedAt: now,
		Signature: syslogSignature(secret, "tenant-a", "edge", line, now, nonce)}
	if _, err := r.Record(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	env.ReceivedAt = now.Add(time.Second)
	if _, err := r.Record(context.Background(), env); !errors.Is(err, ErrSyslogReplay) {
		t.Fatalf("identical frame replay = %v, want replay rejection", err)
	}
	restarted, err := NewSyslogReceiver(cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Record(context.Background(), env); !errors.Is(err, ErrSyslogReplay) {
		t.Fatalf("second receiver replay = %v, want replay rejection", err)
	}
	env.SourceAddress = "192.0.2.2:6514"
	if _, err := restarted.Record(context.Background(), env); !errors.Is(err, ErrSyslogUnauthenticated) {
		t.Fatalf("tenant-a signature on tenant-b source = %v, want unauthenticated", err)
	}
	env.Signature = syslogSignature(secret, "tenant-b", "edge", line, now, nonce)
	if _, err := restarted.Record(context.Background(), env); err != nil {
		t.Fatalf("the other tenant must have its own replay namespace: %v", err)
	}
	for _, at := range []time.Time{now.Add(-6 * time.Minute), now.Add(6 * time.Minute)} {
		env.Signature = syslogSignature(secret, "tenant-b", "edge", line, at, "11111111111111111111111111111111")
		if _, err := r.Record(context.Background(), env); !errors.Is(err, ErrSyslogUnauthenticated) {
			t.Fatalf("out-of-window signed frame at %s = %v", at, err)
		}
	}
	env.Signature = syslogSignature(secret, "tenant-b", "edge", line, now, "22222222222222222222222222222222")
	env.Line = append([]byte(nil), line...)
	env.Line[len(env.Line)-1] = 'X'
	if _, err := r.Record(context.Background(), env); !errors.Is(err, ErrSyslogUnauthenticated) {
		t.Fatalf("tampered line = %v", err)
	}
	env.Line = line
	env.Signature = "sha256=" + hex.EncodeToString(crypto.Sign([]byte(secret), line))
	if _, err := r.Record(context.Background(), env); !errors.Is(err, ErrSyslogUnauthenticated) {
		t.Fatalf("legacy body-only signature = %v", err)
	}
	if len(store.listSyslogEvents("tenant-a")) != 1 || len(store.listSyslogEvents("tenant-b")) != 1 {
		t.Fatal("replays or bad signatures changed tenant event counts")
	}
	if _, err := NewSyslogReceiver(cfg, syslogStoreFunc(func(_ context.Context, ev SyslogEvent) (SyslogEvent, error) { return ev, nil })); err == nil {
		t.Fatal("HMAC source started without an atomic replay store")
	}
}

func TestSyslogReplayCannotSpendRateBudgetOrDowngradeToClientCert(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	line := []byte(`<34>1 2026-12-06T10:00:00Z edge firewall - link - down`)
	store := newSignedSyslogTestStore(10)
	receiver, err := NewSyslogReceiver(SyslogReceiverConfig{
		TenantID: "tenant-a", Now: func() time.Time { return now },
		MaxLineBytes: len(line),
		Sources:      []SyslogSource{{Name: "edge", HMACSecret: "test-secret", TLSClientSubject: "CN=edge", RateLimit: 2}},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(nonce string) string { return syslogSignature("test-secret", "tenant-a", "edge", line, now, nonce) }
	env := SyslogEnvelope{Line: line, Signature: sign("11111111111111111111111111111111"), TLSClientSubject: "CN=edge", ReceivedAt: now}
	if _, err := receiver.Record(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Record(context.Background(), env); !errors.Is(err, ErrSyslogReplay) {
		t.Fatalf("replay = %v", err)
	}
	env.Signature = "v2=broken"
	if _, err := receiver.Record(context.Background(), env); !errors.Is(err, ErrSyslogUnauthenticated) {
		t.Fatalf("bad signed frame downgraded to TLS client certificate: %v", err)
	}
	env.Signature = sign("22222222222222222222222222222222")
	if _, err := receiver.Record(context.Background(), env); err != nil {
		t.Fatalf("replay spent fresh frame quota: %v", err)
	}
	env.Signature = sign("33333333333333333333333333333333")
	if _, err := receiver.Record(context.Background(), env); !errors.Is(err, ErrSyslogRateLimited) {
		t.Fatalf("third fresh frame = %v", err)
	}
	if got := len(store.listSyslogEvents("tenant-a")); got != 2 {
		t.Fatalf("stored events = %d, want 2", got)
	}
}
