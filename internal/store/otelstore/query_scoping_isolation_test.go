// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build isolation

package otelstore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// TENANT-003 / TENANT-004: prove the DB-level row policy — not the application
// WHERE clause — constrains a reader on the PII-heaviest plane. We connect as a
// NON-service ClickHouse user and issue a PREDICATE-FREE read; the row policy
// the control plane installs must still return only the rows of the tenant the
// request names. This is the "split read/write users so the query path cannot
// read cross-tenant even if the app is compromised" guarantee.

func otelCH(t *testing.T) *ClickHouse {
	t.Helper()
	u := os.Getenv("PROBECTL_OTELSTORE_URL")
	if u == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_OTELSTORE_URL not set — otel isolation gate runs in CI")
	}
	c, err := NewClickHouseWithClient(u, 0, nil)
	if err != nil {
		t.Fatalf("clickhouse: %v", err)
	}
	return c
}

// otelCountAs issues a raw predicate-free count over a table as (user,pass),
// bypassing the app-layer WHERE so the DB policy is what scopes the result.
func otelCountAs(t *testing.T, table, user, pass string, tenant ...string) (int, string) {
	t.Helper()
	base, err := url.Parse(os.Getenv("PROBECTL_OTELSTORE_URL"))
	if err != nil {
		t.Fatalf("parse otelstore url: %v", err)
	}
	u := fmt.Sprintf("%s://%s:%s@%s/?query=%s", base.Scheme, user, pass, base.Host,
		url.QueryEscape("SELECT count() AS n FROM "+table+" FORMAT TabSeparated"))
	if len(tenant) > 0 {
		u += "&" + tenantSettingName + "=" + url.QueryEscape(tenant[0])
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("reader request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return -1, string(body)
	}
	var n int
	_, _ = fmt.Sscanf(strings.TrimSpace(string(body)), "%d", &n)
	return n, ""
}

func TestOtelSubjectExportEraseIsTenantScoped(t *testing.T) {
	c := otelCH(t)
	ctx := context.Background()
	now := time.Now().UTC()
	subject := fmt.Sprintf("alice-%d@example.com", now.UnixNano())
	ta := fmt.Sprintf("isootelsubja%d", now.UnixNano())
	tb := fmt.Sprintf("isootelsubjb%d", now.UnixNano())
	defer func() {
		_, _, _ = c.EraseTenant(ctx, ta)
		_, _, _ = c.EraseTenant(ctx, tb)
	}()

	if err := c.WriteSpans(ctx, []Span{
		{TenantID: ta, TraceID: "ta-subject", SpanID: "01", Service: "checkout", Name: "login " + subject, Start: now},
		{TenantID: ta, TraceID: "ta-bob", SpanID: "02", Service: "checkout", Name: "login bob@example.com", Start: now},
		{TenantID: tb, TraceID: "tb-subject", SpanID: "03", Service: "checkout", Name: "login " + subject, Start: now},
	}); err != nil {
		t.Fatalf("write spans: %v", err)
	}
	if err := c.WriteLogs(ctx, []LogRecord{
		{TenantID: ta, TS: now, Service: "checkout", Body: "subject " + subject, TraceID: "ta-subject", SpanID: "01"},
		{TenantID: ta, TS: now, Service: "checkout", Body: "subject bob@example.com", TraceID: "ta-bob", SpanID: "02"},
		{TenantID: tb, TS: now, Service: "checkout", Body: "subject " + subject, TraceID: "tb-subject", SpanID: "03"},
	}); err != nil {
		t.Fatalf("write logs: %v", err)
	}

	var spans, logs bytes.Buffer
	sn, ln, err := c.ExportSubject(ctx, ta, subject, &spans, &logs)
	if err != nil {
		t.Fatalf("export subject: %v", err)
	}
	if sn != 1 || ln != 1 {
		t.Fatalf("subject export counts = spans %d logs %d, want 1/1", sn, ln)
	}
	if strings.Contains(spans.String(), tb) || strings.Contains(logs.String(), tb) {
		t.Fatalf("subject export leaked another tenant:\nspans=%s\nlogs=%s", spans.String(), logs.String())
	}

	deleted, remaining, err := c.EraseSubject(ctx, ta, subject)
	if err != nil {
		t.Fatalf("erase subject: %v", err)
	}
	if deleted != 2 || remaining != 0 {
		t.Fatalf("subject erase counts = deleted %d remaining %d, want 2/0", deleted, remaining)
	}
	gotSpans, err := c.QuerySpans(ctx, ta, SpanQuery{})
	if err != nil {
		t.Fatalf("query tenant A spans: %v", err)
	}
	gotLogs, err := c.QueryLogs(ctx, ta, LogQuery{})
	if err != nil {
		t.Fatalf("query tenant A logs: %v", err)
	}
	if len(gotSpans) != 1 || len(gotLogs) != 1 {
		t.Fatalf("tenant A should retain only non-subject rows: spans=%v logs=%v", gotSpans, gotLogs)
	}
	gotSpans, err = c.QuerySpans(ctx, tb, SpanQuery{})
	if err != nil {
		t.Fatalf("query tenant B spans: %v", err)
	}
	gotLogs, err = c.QueryLogs(ctx, tb, LogQuery{})
	if err != nil {
		t.Fatalf("query tenant B logs: %v", err)
	}
	if len(gotSpans) != 1 || len(gotLogs) != 1 {
		t.Fatalf("tenant B matching subject must be untouched: spans=%v logs=%v", gotSpans, gotLogs)
	}
}

// The setting-scoped reader policy (getSetting('SQL_probectl_tenant')) returns
// one tenant's rows, and FAILS CLOSED: a read with NO setting returns nothing.
func TestOtelSettingScopedReaderPolicy(t *testing.T) {
	c := otelCH(t)
	ctx := context.Background()
	reader := fmt.Sprintf("isootelr%d", time.Now().UnixNano())
	readerPw := "readerpw"

	for _, ddl := range []string{
		fmt.Sprintf(
			"CREATE USER IF NOT EXISTS %s IDENTIFIED BY '%s' SETTINGS %s = ''",
			reader,
			readerPw,
			tenantSettingName,
		),
		fmt.Sprintf("GRANT SELECT ON *.* TO %s", reader),
	} {
		if err := c.exec(ctx, ddl, nil, nil); err != nil {
			t.Fatalf("provision reader: %v", err)
		}
	}
	defer func() { _ = c.exec(ctx, "DROP USER IF EXISTS "+reader, nil, nil) }()

	if err := c.EnsureReaderRowPolicy(ctx, reader); err != nil {
		if strings.Contains(err.Error(), "etting") {
			testsupport.SkipOrFatal(t, "custom settings prefix not configured on this server: %v", err)
		}
		t.Fatalf("EnsureReaderRowPolicy: %v", err)
	}

	// Predicate-free reads of two tenants. Different row counts detect both
	// unfiltered reads and a stuck tenant scope.
	now := time.Now().UTC()
	ta, tb := reader+"-a", reader+"-b"
	defer func() { _, _, _ = c.EraseTenant(ctx, ta); _, _, _ = c.EraseTenant(ctx, tb) }()
	if err := c.WriteSpans(ctx, []Span{
		{TenantID: ta, TraceID: "aa", SpanID: "01", Service: "checkout", Start: now},
		{TenantID: ta, TraceID: "bb", SpanID: "02", Service: "cart", Start: now},
		{TenantID: tb, TraceID: "cc", SpanID: "03", Service: "checkout", Start: now},
	}); err != nil {
		t.Fatalf("write spans: %v", err)
	}
	for tenant, want := range map[string]int{ta: 2, tb: 1} {
		if n, errText := otelCountAs(t, spansTable, reader, readerPw, tenant); errText != "" || n != want {
			t.Fatalf("reader bound to %s: count=%d error=%s, want %d", tenant, n, errText, want)
		}
	}
	n, errText := otelCountAs(t, spansTable, reader, readerPw)
	if errText != "" {
		if strings.Contains(errText, "etting") {
			testsupport.SkipOrFatal(t, "custom settings prefix not configured: %s", errText)
		}
		t.Fatalf("reader read failed: %s", errText)
	}
	if n != 0 {
		t.Fatalf("setting-scoped reader with NO setting saw %d rows, want 0 (fail closed)", n)
	}
}
