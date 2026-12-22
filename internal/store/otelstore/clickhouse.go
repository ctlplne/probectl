// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otelstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/store/chclient"
	"github.com/ctlplne/probectl/internal/store/chmigrate"
)

// ErrNoTenant refuses any tenant-keyed ClickHouse operation without a tenant
// (TENANT-003 — parity with flowstore/pathstore/ebpfstore: the predicate can
// never be omitted by a caller; the PII-heaviest plane fails closed too).
var ErrNoTenant = errors.New("otelstore: tenant_id is required (refusing an unscoped ClickHouse query)")

// ClickHouse persists OTLP traces + logs over the ClickHouse HTTP interface
// (the pathstore/flowstore pattern: zero driver dependencies; an https URL
// is TLS in transit). Every value reaching SQL is a SERVER-BOUND parameter
// ({name:Type} + param_*) — never string-built (ARCH-002 stance).
//
// tenant_id leads both PARTITION BY and ORDER BY so tenant-scoped reads
// prune at the storage layer; the day component keeps parts bounded and the
// retention TTL cheap.

const (
	spansTable = "probectl_otel_spans"
	logsTable  = "probectl_otel_logs"
)

// maxInsertChunk bounds the rows encoded into one OTLP trace/log INSERT body.
// This mirrors flowstore: a hot collector can send sustained batches, so the
// store must not mint one giant body/part per routed tenant group.
const maxInsertChunk = 10_000

// chIdentRe validates a ClickHouse database identifier (names derive from
// UUIDs, never user input — validated, fail closed). Parity with flowstore.
var chIdentRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Target is where one tenant's traces+logs live (S-T2 siloed/hybrid isolation,
// TENANT-001). Zero value = the shared (pooled) store; Database routes to a
// per-tenant ClickHouse database; BaseURL pins a residency data plane.
type Target struct {
	BaseURL  string
	Database string
}

// TargetRouter resolves a tenant's otel-store target using the operation
// context. FAIL CLOSED: a routing error fails the operation rather than landing
// a siloed tenant's PII in the pooled tables.
type TargetRouter func(ctx context.Context, tenantID string) (Target, error)

// qualify renders <database>.<table> for a routed target ("" db = pooled).
func qualify(t Target, table string) (string, error) {
	if t.Database == "" {
		return table, nil
	}
	if !chIdentRe.MatchString(t.Database) {
		return "", fmt.Errorf("otelstore: refusing malformed database name %q", t.Database)
	}
	return t.Database + "." + table, nil
}

// createSpansDDL is the ORIGINAL plain MergeTree shape (v1). Kept verbatim so
// the v1 migration's checksum is immutable; the v2 migration rebuilds it into
// the dedup ReplacingMergeTree below (CORRECT-004).
func createSpansDDL(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String,
  trace_id String, span_id String, parent_span_id String,
  name String, kind LowCardinality(String), service LowCardinality(String),
  start DateTime64(6), duration_ns UInt64,
  status_code LowCardinality(String),
  attrs String
) ENGINE = MergeTree
PARTITION BY (tenant_id, toYYYYMMDD(start))
ORDER BY (tenant_id, start, service, trace_id)`
}

func createLogsDDL(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String,
  ts DateTime64(6),
  severity_num Int32, severity_text LowCardinality(String),
  service LowCardinality(String), body String,
  trace_id String, span_id String,
  attrs String
) ENGINE = MergeTree
PARTITION BY (tenant_id, toYYYYMMDD(ts))
ORDER BY (tenant_id, ts, service)`
}

// CORRECT-004: at-least-once OTLP delivery (otlpsignals.go) can redeliver a
// span/log batch on retry. On a plain MergeTree those become PERMANENT
// duplicates (inflated trace/log counts, double-rendered spans). The dedup
// shape is a ReplacingMergeTree whose sort key ends in the row's natural dedup
// identity — (trace_id, span_id) for spans (the W3C-unique span key) and a
// deterministic dedup_id hash for logs (which carry no native unique id) — so a
// redelivered identical row collapses at merge while genuine rows stay distinct.
// Reads use FINAL to collapse not-yet-merged duplicates at query time.
func createSpansDedupDDL(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String,
  trace_id String, span_id String, parent_span_id String,
  name String, kind LowCardinality(String), service LowCardinality(String),
  start DateTime64(6), duration_ns UInt64,
  status_code LowCardinality(String),
  attrs String
) ENGINE = ReplacingMergeTree
PARTITION BY (tenant_id, toYYYYMMDD(start))
ORDER BY (tenant_id, start, service, trace_id, span_id)`
}

func createLogsDedupDDL(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String,
  ts DateTime64(6),
  severity_num Int32, severity_text LowCardinality(String),
  service LowCardinality(String), body String,
  trace_id String, span_id String,
  attrs String,
  dedup_id String
) ENGINE = ReplacingMergeTree
PARTITION BY (tenant_id, toYYYYMMDD(ts))
ORDER BY (tenant_id, ts, service, dedup_id)`
}

// chMigrations is the otelstore's versioned ClickHouse schema (U-046).
// Shipped versions are immutable — changes are NEW versions.
func chMigrationsFor(spans, logs string) []chmigrate.Migration {
	return []chmigrate.Migration{
		{Version: 1, Name: "create_otel_spans_logs", Statements: []string{
			createSpansDDL(spans), createLogsDDL(logs),
		}},
		// CORRECT-004: rebuild spans + logs into dedup ReplacingMergeTrees. The
		// RENAME is atomic in ClickHouse, so reads never see a missing table.
		// Pre-existing rows carry over (logs get an empty dedup_id — they predate
		// dedup); fresh installs run v1 then v2 and land on the dedup shape.
		{Version: 2, Name: "otel_dedup_replacingmergetree", Statements: []string{
			createSpansDedupDDL(spans + "_dedup"),
			"INSERT INTO " + spans + "_dedup SELECT * FROM " + spans,
			"RENAME TABLE " + spans + " TO " + spans + "_pre_dedup, " +
				spans + "_dedup TO " + spans,
			createLogsDedupDDL(logs + "_dedup"),
			"INSERT INTO " + logs + "_dedup SELECT *, '' AS dedup_id FROM " + logs,
			"RENAME TABLE " + logs + " TO " + logs + "_pre_dedup, " +
				logs + "_dedup TO " + logs,
		},
			// SCHEMA-001: the RENAMEs are flagged by the ClickHouse migration-gate.
			// Data-PRESERVING (INSERT...SELECT first, v1 tables kept as _pre_dedup),
			// so this is an annotated exception.
			Destructive:   true,
			Justification: "atomic dedup rebuild of spans+logs: rows are INSERT...SELECT-copied before each RENAME and the v1 tables are kept as _pre_dedup — no data loss",
		},
		{Version: 3, Name: "trace_sampling_threshold", Statements: []string{
			"ALTER TABLE " + spans + " ADD COLUMN IF NOT EXISTS trace_sampling_threshold LowCardinality(String) DEFAULT ''",
		}},
	}
}

func chMigrations() []chmigrate.Migration { return chMigrationsFor(spansTable, logsTable) }

// CHMigrations exposes the otelstore's ClickHouse migration list to the
// migration-gate (SCHEMA-001).
func CHMigrations() []chmigrate.Migration { return chMigrations() }

// ClickHouse is the production Store.
type ClickHouse struct {
	base   string
	conn   *chclient.Conn // shared transport (TLS client + breaker), CODE-006
	router TargetRouter   // nil = everything pooled (TENANT-001)
	spans  *insertMetrics
	logs   *insertMetrics
	// tenantScoping (TENANT-102 parity): attach the per-request custom
	// setting so the reader row policy can constrain reads at the DB.
	tenantScoping bool
	// reader (DPR-285) is the tenant-read lane: every tenant-scoped pooled
	// read runs on it as the reader login the setting-scoped row policy
	// binds, never as the control login (chclient.RouteRead).
	reader *chclient.Reader
	// readerUser (DPR-323) is the login EnsureReaderRowPolicy bound; the
	// per-tenant database scope (SiloReaderScope) binds the same one.
	readerUser string
}

// WithReader attaches the reader lane (DPR-285): client must authenticate as
// the reader login EnsureReaderRowPolicy binds. With tenant scoping on and no
// reader, tenant reads fail closed (chclient.ErrReaderRequired).
func (c *ClickHouse) WithReader(client *http.Client) *ClickHouse {
	c.reader = chclient.NewReader(client, c.base)
	return c
}

// readerPolicyTables are the pooled tables the reader row policy covers: the
// live spans and logs, plus each retained pre-dedup copy a v2 dedup migration
// left (they hold the same tenants' rows and the reader's default-database
// grant reaches them).
func (c *ClickHouse) readerPolicyTables(ctx context.Context) ([]string, error) {
	tables := []string{spansTable, logsTable}
	for _, live := range []string{spansTable, logsTable} {
		ok, err := c.tableExists(ctx, "", preDedupName(live))
		if err != nil {
			return nil, fmt.Errorf("otelstore: pre-dedup probe: %w", err)
		}
		if ok {
			tables = append(tables, preDedupName(live))
		}
	}
	return tables, nil
}

// VerifyReaderIsolation is the boot proof that the reader lane is DB-enforced
// (chclient.VerifyReader). It runs after EnsureReaderRowPolicy.
func (c *ClickHouse) VerifyReaderIsolation(ctx context.Context, readerUser string) error {
	tables, err := c.readerPolicyTables(ctx)
	if err != nil {
		return err
	}
	return chclient.VerifyReader(ctx, c.conn, c.base, c.reader, chclient.ReaderCheck{
		Plane: "otelstore", ReaderUser: readerUser, TenantSetting: tenantSettingName, Tables: tables,
	})
}

// SiloReaderScope (DPR-323) is this store's reader scope for per-tenant
// databases; scoped reports whether its tenant reads are scoped at all. A
// scoped store's per-tenant reads run as the reader login, so the silo
// provisioner installs this scope on every per-tenant database it creates.
func (c *ClickHouse) SiloReaderScope() (scope chclient.SiloScope, scoped bool) {
	return chclient.SiloScope{
		Plane: "otelstore", Control: c.conn, ControlBase: c.base, Reader: c.reader,
		ReaderUser: c.readerUser, TenantSetting: tenantSettingName,
	}, c.tenantScoping
}

const tenantSettingName = "SQL_probectl_tenant"

type insertMetrics struct {
	rows             *metrics.Counter
	chunks           *metrics.Counter
	errors           *metrics.Counter
	inflight         atomic.Int64
	lastLatencyNanos atomic.Int64
}

func newInsertMetrics(reg *metrics.Registry, signal, title string) *insertMetrics {
	if reg == nil {
		return nil
	}
	m := &insertMetrics{}
	m.rows = reg.Counter("probectl_otelstore_"+signal+"_insert_rows_total",
		title+" rows successfully inserted into ClickHouse.")
	m.chunks = reg.Counter("probectl_otelstore_"+signal+"_insert_chunks_total",
		title+" ClickHouse INSERT chunks successfully written; this is the store-side part-pressure proxy.")
	m.errors = reg.Counter("probectl_otelstore_"+signal+"_insert_errors_total",
		title+" ClickHouse INSERT chunks that failed.")
	reg.Gauge("probectl_otelstore_"+signal+"_insert_inflight",
		title+" ClickHouse INSERT chunks currently in flight or queued in the store writer.", func() float64 {
			return float64(m.inflight.Load())
		})
	reg.Gauge("probectl_otelstore_"+signal+"_insert_last_latency_seconds",
		title+" latency of the most recent ClickHouse INSERT chunk.", func() float64 {
			return float64(m.lastLatencyNanos.Load()) / float64(time.Second)
		})
	return m
}

func (m *insertMetrics) observe(rows int, dur time.Duration, err error) {
	if m == nil {
		return
	}
	m.lastLatencyNanos.Store(dur.Nanoseconds())
	if err != nil {
		if m.errors != nil {
			m.errors.Inc()
		}
		return
	}
	if m.chunks != nil {
		m.chunks.Inc()
	}
	if m.rows != nil {
		m.rows.Add(uint64(rows))
	}
}

// WithMetrics exposes aggregate store-write health at /metrics. These are
// process-wide counters/gauges only: no tenant labels, no trace/log contents.
func (c *ClickHouse) WithMetrics(reg *metrics.Registry) *ClickHouse {
	c.spans = newInsertMetrics(reg, "spans", "OTLP span")
	c.logs = newInsertMetrics(reg, "logs", "OTLP log")
	return c
}

// WithTenantScoping enables per-request custom-setting tenant scoping on
// reads (pair with the reader row policy; see docs/security/tenant-isolation.md).
// Tenant reads then run only on the reader lane (WithReader, DPR-285); without
// one they fail closed rather than run as the control login.
func (c *ClickHouse) WithTenantScoping(on bool) *ClickHouse { c.tenantScoping = on; return c }

// WithRouter installs the silo/residency isolation router (TENANT-001; the
// main.go attach seam). nil keeps everything pooled.
func (c *ClickHouse) WithRouter(r TargetRouter) *ClickHouse { c.router = r; return c }

// route resolves one tenant's target (pooled when no router is installed).
func (c *ClickHouse) route(ctx context.Context, tenantID string) (Target, error) {
	if c.router == nil {
		return Target{}, nil
	}
	return c.router(ctx, tenantID)
}

func (c *ClickHouse) baseFor(base string) string {
	if base == "" {
		return c.base
	}
	return strings.TrimRight(base, "/")
}

// EnsureTenantDatabase creates/migrates a tenant's isolated database +
// spans/logs tables on its data plane (idempotent). TENANT-001.
func (c *ClickHouse) EnsureTenantDatabase(ctx context.Context, t Target, retentionDays int) error {
	if t.Database == "" {
		return fmt.Errorf("otelstore: a tenant database name is required")
	}
	if !chIdentRe.MatchString(t.Database) {
		return fmt.Errorf("otelstore: refusing malformed database name %q", t.Database)
	}
	if err := c.execAt(ctx, t.BaseURL, "CREATE DATABASE IF NOT EXISTS "+t.Database, nil, nil); err != nil {
		return fmt.Errorf("otelstore: create tenant database: %w", err)
	}
	spans, err := qualify(t, spansTable)
	if err != nil {
		return err
	}
	logs, err := qualify(t, logsTable)
	if err != nil {
		return err
	}
	if _, err := chmigrate.Apply(ctx, chExec{c: c, base: t.BaseURL}, "otelstore:"+t.Database, chMigrationsFor(spans, logs), nil); err != nil {
		return fmt.Errorf("otelstore: migrate tenant database: %w", err)
	}
	if retentionDays > 0 {
		for table, col := range map[string]string{spans: "start", logs: "ts"} {
			ttl := fmt.Sprintf("ALTER TABLE %s MODIFY TTL toDateTime(%s) + INTERVAL %d DAY DELETE", table, col, retentionDays)
			if err := c.execAt(ctx, t.BaseURL, ttl, nil, nil); err != nil {
				return fmt.Errorf("otelstore: tenant retention TTL: %w", err)
			}
		}
	}
	return nil
}

// DropTenantDatabase removes a siloed tenant's database (offboard teardown).
func (c *ClickHouse) DropTenantDatabase(ctx context.Context, t Target) error {
	if t.Database == "" || !chIdentRe.MatchString(t.Database) {
		return fmt.Errorf("otelstore: refusing to drop malformed database name %q", t.Database)
	}
	return c.execAt(ctx, t.BaseURL, "DROP DATABASE IF EXISTS "+t.Database, nil, nil)
}

type chExec struct {
	c    *ClickHouse
	base string
}

func (e chExec) Exec(ctx context.Context, sql string, p chmigrate.Params) error {
	return e.c.execAt(ctx, e.base, sql, chParams(p), nil)
}
func (e chExec) Query(ctx context.Context, sql string, p chmigrate.Params) ([]map[string]any, error) {
	return e.c.query(ctx, e.base, "", sql, chParams(p))
}

// NewClickHouseWithClient uses a caller-supplied hardened transport when the
// deployment authenticates ClickHouse without URL userinfo, then applies the
// versioned schema and optional delete-TTLs idempotently.
func NewClickHouseWithClient(rawURL string, retentionDays int, client *http.Client) (*ClickHouse, error) {
	// Hardened egress (U-036): TLS 1.2+/AEAD/verify-on for an https ClickHouse
	// URL; unused for an in-cluster http URL. (flowstore/pathstore predate the
	// ratchet and are allowlisted; this store post-dates it, so it migrates.)
	c := &ClickHouse{base: strings.TrimRight(rawURL, "/"), conn: chclient.NewWithClient(client)}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := chmigrate.Apply(ctx, chExec{c: c}, "otelstore", chMigrations(), nil); err != nil {
		return nil, fmt.Errorf("otelstore: migrate: %w", err)
	}
	if retentionDays > 0 {
		for table, col := range map[string]string{spansTable: "start", logsTable: "ts"} {
			ttl := fmt.Sprintf("ALTER TABLE %s MODIFY TTL toDateTime(%s) + INTERVAL %d DAY DELETE", table, col, retentionDays)
			if err := c.exec(ctx, ttl, nil, nil); err != nil {
				return nil, fmt.Errorf("otelstore: apply retention TTL: %w", err)
			}
		}
	}
	return c, nil
}

// --- writes (JSONEachRow batches) ---

type chSpan struct {
	TenantID          string `json:"tenant_id"`
	TraceID           string `json:"trace_id"`
	SpanID            string `json:"span_id"`
	ParentSpanID      string `json:"parent_span_id"`
	Name              string `json:"name"`
	Kind              string `json:"kind"`
	Service           string `json:"service"`
	Start             string `json:"start"`
	DurationNS        uint64 `json:"duration_ns"`
	StatusCode        string `json:"status_code"`
	Attrs             string `json:"attrs"`
	SamplingThreshold string `json:"trace_sampling_threshold,omitempty"`
}

// WriteSpans inserts JSONEachRow batches, routed per tenant (TENANT-001):
// siloed tenants' spans land in their own database/data-plane.
func (c *ClickHouse) WriteSpans(ctx context.Context, spans []Span) error {
	if len(spans) == 0 {
		return nil
	}
	groups := map[Target][]Span{}
	for i := range spans {
		if spans[i].TenantID == "" {
			continue // never store an unowned row
		}
		t, err := c.route(ctx, spans[i].TenantID)
		if err != nil {
			return fmt.Errorf("otelstore: route tenant %s: %w", spans[i].TenantID, err)
		}
		groups[t] = append(groups[t], spans[i])
	}
	for t, group := range groups {
		table, err := qualify(t, spansTable)
		if err != nil {
			return err
		}
		for start := 0; start < len(group); start += maxInsertChunk {
			end := start + maxInsertChunk
			if end > len(group) {
				end = len(group)
			}
			chunk := group[start:end]
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			for _, s := range chunk {
				attrs, _ := json.Marshal(s.Attrs)
				row := chSpan{
					TenantID: s.TenantID, TraceID: s.TraceID, SpanID: s.SpanID, ParentSpanID: s.ParentSpanID,
					Name: s.Name, Kind: s.Kind, Service: s.Service,
					Start:      timeOrNow(s.Start).UTC().Format("2006-01-02 15:04:05.000000"),
					DurationNS: uint64(max64(int64(s.Duration), 0)), StatusCode: s.StatusCode, Attrs: string(attrs),
					SamplingThreshold: s.SamplingThreshold,
				}
				if err := enc.Encode(row); err != nil {
					return fmt.Errorf("otelstore: encode span: %w", err)
				}
			}
			insert := "INSERT INTO " + table + " SETTINGS async_insert=1, wait_for_async_insert=1 FORMAT JSONEachRow"
			if err := c.execInsertChunk(ctx, t.BaseURL, insert, &buf, len(chunk), c.spans); err != nil {
				return err
			}
		}
	}
	return nil
}

type chLog struct {
	TenantID     string `json:"tenant_id"`
	TS           string `json:"ts"`
	SeverityNum  int32  `json:"severity_num"`
	SeverityText string `json:"severity_text"`
	Service      string `json:"service"`
	Body         string `json:"body"`
	TraceID      string `json:"trace_id"`
	SpanID       string `json:"span_id"`
	Attrs        string `json:"attrs"`
	DedupID      string `json:"dedup_id"` // CORRECT-004: deterministic per-record dedup key
}

type logAttrID struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func canonicalLogAttrs(attrs map[string]string) []logAttrID {
	if len(attrs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]logAttrID, 0, len(keys))
	for _, k := range keys {
		out = append(out, logAttrID{Key: k, Value: attrs[k]})
	}
	return out
}

// logDedupID derives the deterministic dedup key for a log record (CORRECT-003/004):
// a hash over every field that distinguishes one log line from another. A
// redelivered identical record hashes identically (collapsed by the
// ReplacingMergeTree); any genuine difference yields a different id. Logs carry
// no native unique id, so this stands in for the spans' (trace_id, span_id).
func logDedupID(r LogRecord) string {
	identity := struct {
		TenantID     string      `json:"tenant_id"`
		TSUnixNano   int64       `json:"ts_unix_nano"`
		SeverityNum  int32       `json:"severity_num"`
		SeverityText string      `json:"severity_text"`
		Service      string      `json:"service"`
		Body         string      `json:"body"`
		TraceID      string      `json:"trace_id"`
		SpanID       string      `json:"span_id"`
		Attrs        []logAttrID `json:"attrs,omitempty"`
	}{
		TenantID:     r.TenantID,
		TSUnixNano:   timeOrNow(r.TS).UTC().UnixNano(),
		SeverityNum:  r.SeverityNum,
		SeverityText: r.SeverityText,
		Service:      r.Service,
		Body:         r.Body,
		TraceID:      r.TraceID,
		SpanID:       r.SpanID,
		Attrs:        canonicalLogAttrs(r.Attrs),
	}
	payload, _ := json.Marshal(identity)
	h := crypto.Hash(payload)
	return fmt.Sprintf("%x", h[:16])
}

// WriteLogs inserts JSONEachRow batches, routed per tenant (TENANT-001).
func (c *ClickHouse) WriteLogs(ctx context.Context, recs []LogRecord) error {
	if len(recs) == 0 {
		return nil
	}
	groups := map[Target][]LogRecord{}
	for i := range recs {
		if recs[i].TenantID == "" {
			continue
		}
		t, err := c.route(ctx, recs[i].TenantID)
		if err != nil {
			return fmt.Errorf("otelstore: route tenant %s: %w", recs[i].TenantID, err)
		}
		groups[t] = append(groups[t], recs[i])
	}
	for t, group := range groups {
		table, err := qualify(t, logsTable)
		if err != nil {
			return err
		}
		for start := 0; start < len(group); start += maxInsertChunk {
			end := start + maxInsertChunk
			if end > len(group) {
				end = len(group)
			}
			chunk := group[start:end]
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			for _, r := range chunk {
				attrs, _ := json.Marshal(r.Attrs)
				row := chLog{
					TenantID: r.TenantID, TS: timeOrNow(r.TS).UTC().Format("2006-01-02 15:04:05.000000"),
					SeverityNum: r.SeverityNum, SeverityText: r.SeverityText,
					Service: r.Service, Body: r.Body, TraceID: r.TraceID, SpanID: r.SpanID, Attrs: string(attrs),
					DedupID: logDedupID(r), // CORRECT-004
				}
				if err := enc.Encode(row); err != nil {
					return fmt.Errorf("otelstore: encode log: %w", err)
				}
			}
			insert := "INSERT INTO " + table + " SETTINGS async_insert=1, wait_for_async_insert=1 FORMAT JSONEachRow"
			if err := c.execInsertChunk(ctx, t.BaseURL, insert, &buf, len(chunk), c.logs); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *ClickHouse) execInsertChunk(ctx context.Context, base, query string, body *bytes.Buffer, rows int, m *insertMetrics) error {
	if m != nil {
		m.inflight.Add(1)
		defer m.inflight.Add(-1)
	}
	start := time.Now()
	err := c.execAt(ctx, base, query, nil, body)
	if m != nil {
		m.observe(rows, time.Since(start), err)
	}
	return err
}

// --- queries (server-bound parameters only) ---

// QuerySpans returns the tenant's matching spans, newest first.
func (c *ClickHouse) QuerySpans(ctx context.Context, tenant string, q SpanQuery) ([]Span, error) {
	if tenant == "" {
		return nil, ErrNoTenant // TENANT-003: fail closed on an unscoped read
	}
	address, port, err := q.httpServerParams()
	if err != nil {
		return nil, err
	}
	t, err := c.route(ctx, tenant)
	if err != nil {
		return nil, err
	}
	table, err := qualify(t, spansTable)
	if err != nil {
		return nil, err
	}
	// CORRECT-004: FINAL collapses redelivered-duplicate spans (same
	// tenant/start/service/trace/span sort key) at read time so a redelivered
	// trace batch returns each span once.
	sql := `SELECT tenant_id, trace_id, span_id, parent_span_id, name, kind, service,
  toUnixTimestamp64Micro(start) AS start_us, duration_ns, status_code, attrs
FROM ` + table + ` FINAL
WHERE tenant_id = {tenant:String}
  AND ({trace:String} = '' OR trace_id = {trace:String})
  AND ({svc:String} = '' OR service = {svc:String})
  AND ({since:Int64} = 0 OR start >= fromUnixTimestamp64Milli({since:Int64}))
  AND ({until:Int64} = 0 OR start <= fromUnixTimestamp64Milli({until:Int64}))
  AND ({http_addr:String} = '' OR (kind = 'server'
    AND start < fromUnixTimestamp64Milli({until:Int64})
    AND JSONExtractString(attrs, 'server.address') = {http_addr:String}
    AND JSONExtractString(attrs, 'server.port') = {http_port:String}))
ORDER BY start DESC
LIMIT {lim:UInt32}`
	p := chParams{
		"tenant": tenant, "trace": q.TraceID, "svc": q.Service,
		"since": msOrZero(q.Since), "until": msOrZero(q.Until),
		"lim": strconv.Itoa(clampLimit(q.Limit)), "http_addr": address, "http_port": port,
	}
	rows, err := c.queryScoped(ctx, t, tenant, sql, p)
	if err != nil {
		return nil, err
	}
	out := make([]Span, 0, len(rows))
	for _, r := range rows {
		out = append(out, Span{
			TenantID:     str(r["tenant_id"]),
			TraceID:      str(r["trace_id"]),
			SpanID:       str(r["span_id"]),
			ParentSpanID: str(r["parent_span_id"]),
			Name:         str(r["name"]),
			Kind:         str(r["kind"]),
			Service:      str(r["service"]),
			Start:        time.UnixMicro(i64(r["start_us"])).UTC(),
			Duration:     time.Duration(i64(r["duration_ns"])),
			StatusCode:   str(r["status_code"]),
			Attrs:        attrsOf(str(r["attrs"])),
		})
	}
	return out, nil
}

// QueryLogs returns the tenant's matching records, newest first.
func (c *ClickHouse) QueryLogs(ctx context.Context, tenant string, q LogQuery) ([]LogRecord, error) {
	if tenant == "" {
		return nil, ErrNoTenant // TENANT-003: fail closed on an unscoped read
	}
	t, err := c.route(ctx, tenant)
	if err != nil {
		return nil, err
	}
	table, err := qualify(t, logsTable)
	if err != nil {
		return nil, err
	}
	// CORRECT-004: FINAL collapses redelivered-duplicate log records (same
	// dedup_id) at read time so a redelivered log batch returns each record once.
	sql := `SELECT tenant_id, toUnixTimestamp64Micro(ts) AS ts_us, severity_num, severity_text,
  service, body, trace_id, span_id, attrs
FROM ` + table + ` FINAL
WHERE tenant_id = {tenant:String}
  AND ({svc:String} = '' OR service = {svc:String})
  AND ({trace:String} = '' OR trace_id = {trace:String})
  AND ({minsev:Int32} = 0 OR severity_num >= {minsev:Int32})
  AND ({since:Int64} = 0 OR ts >= fromUnixTimestamp64Milli({since:Int64}))
  AND ({until:Int64} = 0 OR ts <= fromUnixTimestamp64Milli({until:Int64}))
ORDER BY ts DESC
LIMIT {lim:UInt32}`
	p := chParams{
		"tenant": tenant, "svc": q.Service, "trace": q.TraceID,
		"minsev": strconv.Itoa(int(q.MinSeverity)),
		"since":  msOrZero(q.Since), "until": msOrZero(q.Until),
		"lim": strconv.Itoa(clampLimit(q.Limit)),
	}
	rows, err := c.queryScoped(ctx, t, tenant, sql, p)
	if err != nil {
		return nil, err
	}
	out := make([]LogRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, LogRecord{
			TenantID:     str(r["tenant_id"]),
			TS:           time.UnixMicro(i64(r["ts_us"])).UTC(),
			SeverityNum:  i32(r["severity_num"]),
			SeverityText: str(r["severity_text"]),
			Service:      str(r["service"]),
			Body:         str(r["body"]),
			TraceID:      str(r["trace_id"]),
			SpanID:       str(r["span_id"]),
			Attrs:        attrsOf(str(r["attrs"])),
		})
	}
	return out, nil
}

// EraseTenant deletes every signal owned by tenant (verifiable deletion,
// TENANT-008). Like flowstore, the mutation runs mutations_sync=2 so it
// returns only once the rows are gone — making the post-delete count a REAL
// verification: deleted = before-after, remaining = after (0 when clean).
// preDedupName is the data-preserving copy the v2 OTLP dedup migration retains
// (RENAME <table> TO <table>_pre_dedup). Erasure must reach it too (TEN-03):
// the retained spans/logs copies hold the same tenant rows, so a deletion that
// skipped them would leave data behind while the attestation reported
// verified_zero.
func preDedupName(table string) string { return table + "_pre_dedup" }

// tableExists reports whether the (db-qualified when siloed) table exists on
// base. A store that never ran the dedup migration has no _pre_dedup copy, and
// ALTER ... DELETE on a missing table errors — so erasure probes first.
func (c *ClickHouse) tableExists(ctx context.Context, base, qualified string) (bool, error) {
	rows, err := c.query(ctx, base, "", "EXISTS TABLE "+qualified, chParams{})
	if err != nil {
		return false, err
	}
	return len(rows) > 0 && i64(rows[0]["result"]) == 1, nil
}

func (c *ClickHouse) EraseTenant(ctx context.Context, tenant string) (deleted, remaining int, err error) {
	if tenant == "" {
		return 0, -1, ErrNoTenant // TENANT-003: never mutate across all tenants
	}
	t, err := c.route(ctx, tenant)
	if err != nil {
		return 0, -1, err
	}
	// TENANT-001: a siloed tenant's whole database is DROPPED (the spans + logs
	// tables, their _pre_dedup copies, and the database go together) —
	// count-verified as zero.
	if t.Database != "" {
		if err := c.DropTenantDatabase(ctx, t); err != nil {
			return 0, -1, err
		}
		return 0, 0, nil
	}
	for _, table := range []string{spansTable, logsTable} {
		tables := []string{table}
		// TEN-03: a v2 dedup migration retains probectl_otel_{spans,logs}_pre_dedup
		// with every tenant's pre-dedup rows; erase this tenant's rows there too
		// and count them, so verified_zero reflects the retained copy.
		if ok, err := c.tableExists(ctx, t.BaseURL, preDedupName(table)); err != nil {
			return 0, -1, fmt.Errorf("otelstore: erase tenant: pre-dedup probe: %w", err)
		} else if ok {
			tables = append(tables, preDedupName(table))
		}
		for _, tb := range tables {
			before, err := c.countTenant(ctx, t, tb, tenant)
			if err != nil {
				return 0, -1, err
			}
			if err := c.execAt(ctx, t.BaseURL, "ALTER TABLE "+tb+" DELETE WHERE tenant_id = {tenant:String} SETTINGS mutations_sync = 2",
				chParams{"tenant": tenant}, nil); err != nil {
				return 0, -1, err
			}
			after, err := c.countTenant(ctx, t, tb, tenant)
			if err != nil {
				return 0, -1, err
			}
			deleted += before - after
			remaining += after
		}
	}
	return deleted, remaining, nil
}

// PruneTenantBefore removes one tenant's spans and logs older than cutoff, from
// its own database when it has one: the tenant's own retention clock, which may
// be tighter than the deployment's table TTL. The count runs as the control
// login, so a reader policy can never hide rows from it.
func (c *ClickHouse) PruneTenantBefore(ctx context.Context, tenant string, cutoff time.Time) (deleted int, err error) {
	if tenant == "" {
		return 0, ErrNoTenant // TENANT-003: never mutate across all tenants
	}
	if cutoff.IsZero() {
		return 0, nil
	}
	t, err := c.route(ctx, tenant)
	if err != nil {
		return 0, err
	}
	params := chParams{"tenant": tenant, "cutoff": cutoff.UTC().Format("2006-01-02 15:04:05.000000")}
	for _, plane := range []struct{ table, clock string }{{spansTable, "start"}, {logsTable, "ts"}} {
		where := " WHERE tenant_id = {tenant:String} AND " + plane.clock + " < {cutoff:DateTime64(6)}"
		for _, name := range []string{plane.table, preDedupName(plane.table)} {
			table, err := qualify(t, name)
			if err != nil {
				return deleted, err
			}
			if name != plane.table {
				// The copy a dedup migration kept holds the oldest rows of all.
				if ok, err := c.tableExists(ctx, t.BaseURL, table); err != nil {
					return deleted, fmt.Errorf("otelstore: prune tenant: pre-dedup probe: %w", err)
				} else if !ok {
					continue
				}
			}
			rows, err := c.query(ctx, t.BaseURL, "", "SELECT count() AS n FROM "+table+where, params)
			if err != nil {
				return deleted, err
			}
			if err := c.execAt(ctx, t.BaseURL, "ALTER TABLE "+table+" DELETE"+where+" SETTINGS mutations_sync = 2", params, nil); err != nil {
				return deleted, err
			}
			deleted += chclient.Count(rows)
		}
	}
	return deleted, nil
}

// EraseSubject deletes one tenant's OTLP spans/logs that mention subject in
// query-visible fields, then verifies the same tenant+subject predicate reads
// zero. Unlike tenant erasure, a siloed tenant keeps its database; only matching
// subject rows are removed.
func (c *ClickHouse) EraseSubject(ctx context.Context, tenant, subject string) (deleted, remaining int, err error) {
	if tenant == "" {
		return 0, -1, ErrNoTenant
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return 0, -1, nil
	}
	t, err := c.route(ctx, tenant)
	if err != nil {
		return 0, -1, err
	}
	p := chParams{"tenant": tenant, "subject": subject}
	for _, spec := range []struct {
		table     string
		predicate string
	}{
		{spansTable, otelSpanSubjectPredicate()},
		{logsTable, otelLogSubjectPredicate()},
	} {
		tables := []string{spec.table}
		// TEN-03: EraseSubject keeps the database (even for siloed tenants), so
		// the retained pre-dedup copy is not otherwise erased. Include it when a
		// dedup migration created it (qualify handles the siloed <db>. prefix).
		qpre, err := qualify(t, preDedupName(spec.table))
		if err != nil {
			return deleted, -1, err
		}
		if ok, err := c.tableExists(ctx, t.BaseURL, qpre); err != nil {
			return deleted, -1, fmt.Errorf("otelstore: erase subject: pre-dedup probe: %w", err)
		} else if ok {
			tables = append(tables, preDedupName(spec.table))
		}
		for _, tb := range tables {
			before, err := c.countSubject(ctx, t, tb, spec.predicate, p)
			if err != nil {
				return deleted, -1, err
			}
			qt, err := qualify(t, tb)
			if err != nil {
				return deleted, -1, err
			}
			if err := c.execAt(ctx, t.BaseURL, "ALTER TABLE "+qt+" DELETE WHERE "+spec.predicate+" SETTINGS mutations_sync = 2", p, nil); err != nil {
				return deleted, -1, err
			}
			after, err := c.countSubject(ctx, t, tb, spec.predicate, p)
			if err != nil {
				return deleted, -1, err
			}
			deleted += before - after
			remaining += after
		}
	}
	return deleted, remaining, nil
}

// ExportSubject streams matching spans and logs for one tenant as JSON Lines.
func (c *ClickHouse) ExportSubject(ctx context.Context, tenant, subject string, spansW, logsW io.Writer) (spans, logs int64, err error) {
	if tenant == "" {
		return 0, 0, ErrNoTenant
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return 0, 0, nil
	}
	t, err := c.route(ctx, tenant)
	if err != nil {
		return 0, 0, err
	}
	p := chParams{"tenant": tenant, "subject": subject}
	for _, spec := range []struct {
		table     string
		predicate string
		w         io.Writer
		into      *int64
	}{
		{spansTable, otelSpanSubjectPredicate(), spansW, &spans},
		{logsTable, otelLogSubjectPredicate(), logsW, &logs},
	} {
		qt, err := qualify(t, spec.table)
		if err != nil {
			return spans, logs, err
		}
		n, err := c.exportRows(ctx, t, tenant, "SELECT * FROM "+qt+" WHERE "+spec.predicate+" FORMAT JSONEachRow", p, spec.w)
		if err != nil {
			return spans, logs, err
		}
		*spec.into = n
	}
	return spans, logs, nil
}

// countTenant counts one tenant's rows in a routed table (erase verification).
// DPR-285: erasure verification runs as the control login, so the count sees
// every row the control login wrote, independent of the reader policy (a
// policy that hid rows could never fake a verified zero).
func (c *ClickHouse) countTenant(ctx context.Context, t Target, table, tenant string) (int, error) {
	if tenant == "" {
		return 0, ErrNoTenant // TENANT-003: never count across all tenants
	}
	qt, err := qualify(t, table)
	if err != nil {
		return 0, err
	}
	rows, err := c.query(ctx, t.BaseURL, "",
		"SELECT count() AS n FROM "+qt+" WHERE tenant_id = {tenant:String}", chParams{"tenant": tenant})
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return countOf(rows[0]["n"]), nil
}

// countSubject is DSAR erasure verification: the control login, for the same
// reason as countTenant (DPR-285).
func (c *ClickHouse) countSubject(ctx context.Context, t Target, table, predicate string, p chParams) (int, error) {
	qt, err := qualify(t, table)
	if err != nil {
		return 0, err
	}
	rows, err := c.query(ctx, t.BaseURL, "",
		"SELECT count() AS n FROM "+qt+" WHERE "+predicate, p)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return countOf(rows[0]["n"]), nil
}

// otelSpanSubjectPredicate / otelLogSubjectPredicate match one tenant's spans
// and logs about the DSAR subject (TEN-05). The previous positionCaseInsensitive
// scan ran over EVERY column including the structured identity columns and the
// raw attrs JSON blob, so subject "10.0.0.1" also hit "10.0.0.10"/"110.0.0.1" in
// a trace id, service name or attribute value — one request leaked/destroyed
// three subjects' rows. Now:
//   - structured identity columns (trace/span ids, service, kind, status,
//     severity) compare by EXACT equality, so neighboring ids never collide;
//   - attrs is matched by EXACT attribute VALUE (JSONExtractKeysAndValues), not a
//     whole-blob substring, so {"ip":"10.0.0.10"} is not hit by "10.0.0.1";
//   - the span `name` and log `body` are the only genuinely free-text columns —
//     a subject identifier legitimately appears embedded in prose there (e.g. a
//     log line "login alice@example.com") — so they keep a documented,
//     column-scoped case-insensitive contains, mirroring the Postgres policy's
//     `contains` on free-text columns (docs/guardrails.md G7-1).
func otelSpanSubjectPredicate() string {
	return `tenant_id = {tenant:String} AND (
trace_id = {subject:String} OR
span_id = {subject:String} OR
parent_span_id = {subject:String} OR
kind = {subject:String} OR
service = {subject:String} OR
status_code = {subject:String} OR
positionCaseInsensitive(name, {subject:String}) > 0 OR
arrayExists(kv -> kv.2 = {subject:String}, JSONExtractKeysAndValues(attrs, 'String')))`
}

func otelLogSubjectPredicate() string {
	return `tenant_id = {tenant:String} AND (
service = {subject:String} OR
trace_id = {subject:String} OR
span_id = {subject:String} OR
severity_text = {subject:String} OR
positionCaseInsensitive(body, {subject:String}) > 0 OR
arrayExists(kv -> kv.2 = {subject:String}, JSONExtractKeysAndValues(attrs, 'String')))`
}

// ExportTenantSpans and ExportTenantLogs stream every span or log record the
// tenant owns as JSON Lines from its routed table: the OTLP planes of the
// tenant portability bundle. FINAL collapses redelivered duplicates, so the
// bundle holds what the tenant's own reads return.
func (c *ClickHouse) ExportTenantSpans(ctx context.Context, tenant string, w io.Writer) (int64, error) {
	return c.exportTenant(ctx, tenant, spansTable, "start, trace_id, span_id", w)
}

func (c *ClickHouse) ExportTenantLogs(ctx context.Context, tenant string, w io.Writer) (int64, error) {
	return c.exportTenant(ctx, tenant, logsTable, "ts, service", w)
}

func (c *ClickHouse) exportTenant(ctx context.Context, tenant, table, orderBy string, w io.Writer) (int64, error) {
	if tenant == "" {
		return 0, ErrNoTenant
	}
	t, err := c.route(ctx, tenant)
	if err != nil {
		return 0, err
	}
	qt, err := qualify(t, table)
	if err != nil {
		return 0, err
	}
	return c.exportRows(ctx, t, tenant,
		"SELECT * FROM "+qt+" FINAL WHERE tenant_id = {tenant:String} ORDER BY "+orderBy+" FORMAT JSONEachRow",
		chParams{"tenant": tenant}, w)
}

// exportRows streams one tenant-scoped JSONEachRow query straight from the
// ClickHouse response into w, returning the rows written.
// DPR-285: an export is a tenant read, so it rides the reader lane.
func (c *ClickHouse) exportRows(ctx context.Context, t Target, tenant, sql string, p chParams, w io.Writer) (int64, error) {
	lane, err := c.readLane(t, tenant)
	if err != nil {
		return 0, err
	}
	u := c.laneBase(lane, t.BaseURL) + "/?query=" + url.QueryEscape(sql) + p.qs()
	if c.tenantScoping {
		u += "&" + url.QueryEscape(tenantSettingName) + "=" + url.QueryEscape(tenant)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	resp, err := lane.Conn.Do(lane.Key, req)
	if err != nil {
		return 0, fmt.Errorf("otelstore: export: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("otelstore: export status %d: %s", resp.StatusCode, b)
	}
	return chclient.CopyRows(w, resp.Body)
}

// Close is a no-op (stateless HTTP client).
func (c *ClickHouse) Close() error { return nil }

// chUserRe is the shape a ClickHouse USER identifier may take in our DDL
// (identifiers cannot travel as bound parameters; validated before quoting —
// fail closed on anything else). Parity with flowstore/pathstore.
var chUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$`)

func chValidUser(u string) error {
	if !chUserRe.MatchString(u) {
		return fmt.Errorf("refusing malformed ClickHouse user identifier %q", u)
	}
	return nil
}

// EnsureReaderRowPolicy installs the SETTING-SCOPED row policy (TENANT-003 /
// TENANT-102 parity): the readerUser's SELECTs on the spans+logs tables are
// constrained to rows whose tenant_id equals the per-request custom setting
// SQL_probectl_tenant. An UNSET setting matches NO rows — fail closed. The
// PII-heaviest plane now has the same DB backstop as flowstore: a query path
// that omits the WHERE still cannot cross tenants. See
// docs/security/tenant-isolation.md.
func (c *ClickHouse) EnsureReaderRowPolicy(ctx context.Context, readerUser string) error {
	if err := chValidUser(readerUser); err != nil {
		return fmt.Errorf("otelstore: reader user: %w", err)
	}
	tables, err := c.readerPolicyTables(ctx)
	if err != nil {
		return err
	}
	for _, table := range tables {
		for _, ddl := range chclient.ReaderRowPolicyStatements("probectl_reader_scope", table, tenantSettingName, readerUser) {
			if err := c.exec(ctx, ddl, nil, nil); err != nil {
				return fmt.Errorf("otelstore: reader row policy: %w", err)
			}
		}
	}
	c.readerUser = readerUser
	return nil
}

// ensureRowPolicies installs DB-LEVEL tenancy on the spans+logs tables
// (TENANT-003 / U-026 parity with flowstore): per-tenant ClickHouse users
// (named exactly the tenant id) are row-filtered to tenant_id = currentUser(),
// while serviceUser keeps full access. Direct CH access with a tenant
// credential can then never cross tenants, independent of this codebase.
func (c *ClickHouse) ensureRowPolicies(ctx context.Context, serviceUser string) error {
	if serviceUser == "" {
		serviceUser = "default"
	}
	if err := chValidUser(serviceUser); err != nil {
		return fmt.Errorf("otelstore: service user: %w", err)
	}
	for _, table := range []string{spansTable, logsTable} {
		for _, ddl := range []string{
			fmt.Sprintf("CREATE ROW POLICY IF NOT EXISTS probectl_tenant_isolation ON %s FOR SELECT USING tenant_id = currentUser() TO ALL EXCEPT %s", table, chclient.QuotePolicyUser(serviceUser)),
			fmt.Sprintf("CREATE ROW POLICY IF NOT EXISTS probectl_service_access ON %s FOR SELECT USING 1 TO %s", table, chclient.QuotePolicyUser(serviceUser)),
		} {
			if err := c.exec(ctx, ddl, nil, nil); err != nil {
				return fmt.Errorf("otelstore: row policy: %w", err)
			}
		}
	}
	return nil
}

var _ Store = (*ClickHouse)(nil)

// --- HTTP plumbing (the pathstore/flowstore shape, self-contained) ---

type chParams map[string]string

func (p chParams) qs() string {
	var b strings.Builder
	for k, v := range p {
		b.WriteString("&param_")
		b.WriteString(url.QueryEscape(k))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(v))
	}
	return b.String()
}

// queryScoped runs one tenant read (TENANT-003, DPR-285, DPR-323). With scoping
// on, every tenant read, pooled or of a routed per-tenant database, runs on
// the reader lane as the reader login, carrying the per-request tenant setting
// the reader row policy filters on (chclient.RouteRead, chclient.SiloScope).
func (c *ClickHouse) queryScoped(ctx context.Context, t Target, tenant, sql string, p chParams) ([]map[string]any, error) {
	lane, err := c.readLane(t, tenant)
	if err != nil {
		return nil, err
	}
	scope := ""
	if c.tenantScoping {
		scope = "&" + url.QueryEscape(tenantSettingName) + "=" + url.QueryEscape(tenant)
	}
	return c.queryOn(ctx, lane.Conn, lane.Key, c.laneBase(lane, t.BaseURL), scope, sql, p)
}

func (c *ClickHouse) readLane(t Target, tenant string) (chclient.ReadLane, error) {
	return chclient.RouteRead(c.tenantScoping, tenant, t.Database != "", t.BaseURL, c.conn, c.reader)
}

func (c *ClickHouse) laneBase(lane chclient.ReadLane, routed string) string {
	if lane.Base != "" {
		return lane.Base
	}
	return c.baseFor(routed)
}

// query runs an operational read as the control login (migration ledger,
// table probes, erasure verification) — never a read whose rows are served to
// a tenant.
func (c *ClickHouse) query(ctx context.Context, base, extraQS, sql string, p chParams) ([]map[string]any, error) {
	return c.queryOn(ctx, c.conn, base, c.baseFor(base), extraQS, sql, p)
}

func (c *ClickHouse) queryOn(ctx context.Context, conn *chclient.Conn, key, endpoint, extraQS, sql string, p chParams) ([]map[string]any, error) {
	u := endpoint + "/?query=" + url.QueryEscape(sql+" FORMAT JSON") + p.qs() + extraQS
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := conn.Do(key, req)
	if err != nil {
		return nil, fmt.Errorf("otelstore: clickhouse request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("otelstore: clickhouse status %d: %s", resp.StatusCode, b)
	}
	var out struct {
		Data []map[string]any `json:"data"`
	}
	body, err := chclient.ReadResponseBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("otelstore: read result: %w", err)
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&out); err != nil {
		return nil, fmt.Errorf("otelstore: decode result: %w", err)
	}
	return out.Data, nil
}

// exec runs against the deployment-default endpoint (DDL, migrations, policies).
func (c *ClickHouse) exec(ctx context.Context, query string, p chParams, body io.Reader) error {
	return c.execAt(ctx, "", query, p, body)
}

// execAt runs against a routed data-plane endpoint ("" = default) so siloed
// tenants on a residency plane hit the right server (TENANT-001).
func (c *ClickHouse) execAt(ctx context.Context, base, query string, p chParams, body io.Reader) error {
	u := c.baseFor(base) + "/?query=" + url.QueryEscape(query) + p.qs()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, body)
	if err != nil {
		return err
	}
	resp, err := c.do(base, req)
	if err != nil {
		return fmt.Errorf("otelstore: clickhouse request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("otelstore: clickhouse status %d: %s", resp.StatusCode, b)
	}
	return nil
}

func (c *ClickHouse) do(base string, req *http.Request) (*http.Response, error) {
	return c.conn.Do(base, req) // shared transport + breaker (CODE-006); base picks the per-silo breaker
}

// --- result coercion helpers (ClickHouse JSON renders numbers as strings) ---

func str(v any) string {
	s, _ := v.(string)
	return s
}

func i64(v any) int64 {
	switch n := v.(type) {
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	case float64:
		return int64(n)
	default:
		return 0
	}
}

// i32 is i64 for an Int32 column (severity_num): numeric text is parsed at 32
// bits, so the value already fits the int32 it lands in.
func i32(v any) int32 {
	switch n := v.(type) {
	case string:
		i, _ := strconv.ParseInt(n, 10, 32)
		return int32(i)
	case float64:
		return int32(int64(n))
	default:
		return 0
	}
}

// countOf reads a count() cell as an int. ClickHouse renders the UInt64 count
// as a decimal string, parsed here at the platform int size (strconv.Atoi), so
// no 64-bit value is narrowed to int on the way out.
func countOf(v any) int {
	switch n := v.(type) {
	case string:
		i, _ := strconv.Atoi(n)
		return i
	case float64:
		return int(n)
	default:
		return 0
	}
}

func attrsOf(s string) map[string]string {
	if s == "" || s == "null" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
}

func msOrZero(t time.Time) string {
	if t.IsZero() {
		return "0"
	}
	return strconv.FormatInt(t.UnixMilli(), 10)
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
