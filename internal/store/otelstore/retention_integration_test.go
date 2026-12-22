// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package otelstore

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// A tenant's own retention removes that tenant's old spans and logs, wherever
// they live, and nothing else. The setting used to be accepted and then do
// nothing on ClickHouse.
func TestATenantsOwnRetentionPrunesOnlyItsOldSpansAndLogs(t *testing.T) {
	rawURL := os.Getenv("PROBECTL_OTELSTORE_URL")
	if rawURL == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_OTELSTORE_URL not set — the ClickHouse OTLP retention test runs in CI")
	}
	c, err := NewClickHouseWithClient(rawURL, 0, nil)
	if err != nil {
		t.Fatalf("clickhouse: %v", err)
	}
	ctx := t.Context()
	stamp := time.Now().UnixNano()
	pooled, neighbor, siloed := fmt.Sprintf("otel-keep-a-%d", stamp), fmt.Sprintf("otel-keep-b-%d", stamp), fmt.Sprintf("otel-keep-s-%d", stamp)
	silo := Target{Database: fmt.Sprintf("t_otel_keep_%d", stamp)}
	if err := c.EnsureTenantDatabase(ctx, silo, 0); err != nil {
		t.Fatal(err)
	}
	c.WithRouter(func(_ context.Context, tenant string) (Target, error) {
		if tenant == siloed {
			return silo, nil
		}
		return Target{}, nil
	})
	t.Cleanup(func() {
		for _, tenant := range []string{pooled, neighbor, siloed} {
			_, _, _ = c.EraseTenant(context.Background(), tenant)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	for _, tenant := range []string{pooled, neighbor, siloed} {
		var spans []Span
		var logs []LogRecord
		for day := range 5 {
			at := now.Add(-time.Duration(day) * 24 * time.Hour)
			spans = append(spans, Span{TenantID: tenant, TraceID: fmt.Sprintf("%032x", day+1), SpanID: fmt.Sprintf("%016x", day+1),
				Name: "GET /", Kind: "server", Service: "checkout", Start: at, Duration: time.Millisecond, StatusCode: "ok"})
			logs = append(logs, LogRecord{TenantID: tenant, TS: at, SeverityNum: 9, Service: "checkout", Body: fmt.Sprintf("day %d", day)})
		}
		if err := c.WriteSpans(ctx, spans); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteLogs(ctx, logs); err != nil {
			t.Fatal(err)
		}
	}
	// The copy an old dedup migration kept holds this tenant's oldest rows too.
	if err := c.execAt(ctx, "", "INSERT INTO "+preDedupName(spansTable)+" (tenant_id, start, service) VALUES ({tenant:String}, {at:DateTime64(6)}, 'checkout')",
		chParams{"tenant": pooled, "at": now.Add(-96 * time.Hour).Format("2006-01-02 15:04:05.000000")}, nil); err != nil {
		t.Fatal(err)
	}
	for tenant, want := range map[string]int{pooled: 7, siloed: 6} {
		if deleted, err := c.PruneTenantBefore(ctx, tenant, now.Add(-36*time.Hour)); err != nil || deleted != want {
			t.Fatalf("prune %s = %d, %v; want %d rows older than a day and a half", tenant, deleted, err, want)
		}
	}
	for tenant, want := range map[string]int{pooled: 2, siloed: 2, neighbor: 5} {
		spans, err := c.QuerySpans(ctx, tenant, SpanQuery{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		logs, err := c.QueryLogs(ctx, tenant, LogQuery{Limit: 100})
		if err != nil || len(spans) != want || len(logs) != want {
			t.Fatalf("%s keeps %d spans and %d logs, %v; want %d of each", tenant, len(spans), len(logs), err, want)
		}
	}
	if _, err := c.PruneTenantBefore(ctx, "", now); err == nil {
		t.Fatal("a prune without a tenant was accepted")
	}
}
