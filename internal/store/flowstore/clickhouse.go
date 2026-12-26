// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/breaker"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store/chclient"
	"github.com/ctlplne/probectl/internal/store/chmigrate"
)

// tenant_id leads both the partition and the ORDER BY so tenant-scoped reads
// prune at the storage layer (docs/architecture.md and CONTRIBUTING.md); the day component bounds part
// sizes at NetFlow volumes and makes the retention TTL cheap to apply. The
// LowCardinality columns keep the high-volume dictionary small.
func createFlowsDDL(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String, agent_id String, exporter String, obs_domain UInt32,
  protocol LowCardinality(String),
  ts DateTime64(3), start_ts DateTime64(3),
  src_addr String, dst_addr String, src_port UInt16, dst_port UInt16,
  transport LowCardinality(String), net_type LowCardinality(String),
  in_if UInt32, out_if UInt32, vlan UInt16, tos UInt8, tcp_flags UInt8, next_hop String,
  bytes UInt64, packets UInt64, sampling UInt64, bytes_scaled UInt64, packets_scaled UInt64,
  src_asn UInt32, src_as_name String, src_country LowCardinality(String),
  dst_asn UInt32, dst_as_name String, dst_country LowCardinality(String)
) ENGINE = MergeTree
PARTITION BY (tenant_id, toYYYYMMDD(ts))
ORDER BY (tenant_id, ts, exporter, src_addr, dst_addr)`
}

// createFlowsDedupDDL is the CORRECT-002 dedup shape: a ReplacingMergeTree with
// a per-row row_id in the sort key. At-least-once delivery can redeliver a flow
// batch; ReplacingMergeTree collapses rows whose ENTIRE sort key matches at
// merge time, and row_id (a deterministic hash of the flow's identifying
// fields) is identical for a redelivered identical row but distinct for genuine
// flows — so duplicates are removed without collapsing real traffic. Fresh
// pooled and siloed installs run the versioned v1-to-v2 migration sequence and
// end on this shape; an existing v1 table is rebuilt into it.
func createFlowsDedupDDL(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String, agent_id String, exporter String, obs_domain UInt32,
  protocol LowCardinality(String),
  ts DateTime64(3), start_ts DateTime64(3),
  src_addr String, dst_addr String, src_port UInt16, dst_port UInt16,
  transport LowCardinality(String), net_type LowCardinality(String),
  in_if UInt32, out_if UInt32, vlan UInt16, tos UInt8, tcp_flags UInt8, next_hop String,
  bytes UInt64, packets UInt64, sampling UInt64, bytes_scaled UInt64, packets_scaled UInt64,
  src_asn UInt32, src_as_name String, src_country LowCardinality(String),
  dst_asn UInt32, dst_as_name String, dst_country LowCardinality(String),
  row_id String
) ENGINE = ReplacingMergeTree
PARTITION BY (tenant_id, toYYYYMMDD(ts))
ORDER BY (tenant_id, ts, exporter, src_addr, dst_addr, src_port, dst_port, protocol, row_id)`
}

// flowRowID derives the deterministic dedup key for a flow row (CORRECT-002):
// a hash over every field that distinguishes one observed flow from another.
// A redelivered identical row hashes identically (collapsed by the
// ReplacingMergeTree); any genuine difference yields a different id.
func flowRowID(r Row) string {
	if r.RoutingCaptureKey != "" {
		// Insert validation recomputes this key from the original digest,
		// tenant, sender and exact routing tuple. Enrichment is not identity.
		return "flow_capture_v1:" + r.RoutingCaptureKey
	}
	identity := struct {
		TenantID      string `json:"tenant_id"`
		AgentID       string `json:"agent_id"`
		Exporter      string `json:"exporter"`
		ObsDomain     uint32 `json:"obs_domain"`
		Protocol      string `json:"protocol"`
		TSUnixNano    int64  `json:"ts_unix_nano"`
		StartUnixNano int64  `json:"start_unix_nano"`
		SrcAddr       string `json:"src_addr"`
		DstAddr       string `json:"dst_addr"`
		SrcPort       uint16 `json:"src_port"`
		DstPort       uint16 `json:"dst_port"`
		Transport     string `json:"transport"`
		NetType       string `json:"net_type"`
		InIf          uint32 `json:"in_if"`
		OutIf         uint32 `json:"out_if"`
		VLAN          uint16 `json:"vlan"`
		ToS           uint8  `json:"tos"`
		TCPFlags      uint8  `json:"tcp_flags"`
		NextHop       string `json:"next_hop"`
		Bytes         uint64 `json:"bytes"`
		Packets       uint64 `json:"packets"`
		Sampling      uint64 `json:"sampling"`
		BytesScaled   uint64 `json:"bytes_scaled"`
		PacketsScaled uint64 `json:"packets_scaled"`
		SrcASN        uint32 `json:"src_asn"`
		SrcASName     string `json:"src_as_name"`
		SrcCountry    string `json:"src_country"`
		DstASN        uint32 `json:"dst_asn"`
		DstASName     string `json:"dst_as_name"`
		DstCountry    string `json:"dst_country"`
	}{
		TenantID:      r.TenantID,
		AgentID:       r.AgentID,
		Exporter:      r.Exporter,
		ObsDomain:     r.ObsDomain,
		Protocol:      r.Protocol,
		TSUnixNano:    r.TS.UnixNano(),
		StartUnixNano: r.StartTS.UnixNano(),
		SrcAddr:       r.SrcAddr,
		DstAddr:       r.DstAddr,
		SrcPort:       r.SrcPort,
		DstPort:       r.DstPort,
		Transport:     r.Transport,
		NetType:       r.NetType,
		InIf:          r.InIf,
		OutIf:         r.OutIf,
		VLAN:          r.VLAN,
		ToS:           r.ToS,
		TCPFlags:      r.TCPFlags,
		NextHop:       r.NextHop,
		Bytes:         r.Bytes,
		Packets:       r.Packets,
		Sampling:      r.Sampling,
		BytesScaled:   r.BytesScaled,
		PacketsScaled: r.PacketsScaled,
		SrcASN:        r.SrcASN,
		SrcASName:     r.SrcASName,
		SrcCountry:    r.SrcCountry,
		DstASN:        r.DstASN,
		DstASName:     r.DstASName,
		DstCountry:    r.DstCountry,
	}
	payload, _ := json.Marshal(identity)
	h := crypto.Hash(payload)
	return fmt.Sprintf("%x", h[:16])
}

const (
	sharedFlowsTable       = "probectl_flows"
	sharedFlowRollupsTable = "probectl_flow_rollups_hour"
	sharedFlowRollupsMV    = "probectl_flow_rollups_hour_mv"
)

// createFlowRollupsDDL is the long-retention/hourly aggregate store
// (COMPETE-011): raw high-cardinality rows can age out via TTL while these
// tenant-partitioned hourly summaries remain queryable.
func createFlowRollupsDDL(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String,
  bucket DateTime,
  protocol LowCardinality(String),
  exporter String,
  src_addr String,
  dst_addr String,
  transport LowCardinality(String),
  row_id String,
  bytes_scaled UInt64,
  packets_scaled UInt64,
  flow_count UInt64
) ENGINE = ReplacingMergeTree
PARTITION BY (tenant_id, toYYYYMMDD(bucket))
ORDER BY (tenant_id, bucket, protocol, exporter, src_addr, dst_addr, transport, row_id)`
}

func createFlowRollupsMVDDL(view, source, dest string) string {
	return `CREATE MATERIALIZED VIEW IF NOT EXISTS ` + view + ` TO ` + dest + ` AS
SELECT tenant_id,
  toStartOfHour(ts) AS bucket,
  protocol,
  exporter,
  src_addr,
  dst_addr,
  transport,
  row_id,
  bytes_scaled,
  packets_scaled,
  toUInt64(1) AS flow_count
FROM ` + source + `
WHERE row_id != ''`
}

func createFlowRollupsMVWithLegacyDDL(view, source, dest string) string {
	return `CREATE MATERIALIZED VIEW IF NOT EXISTS ` + view + ` TO ` + dest + ` AS
SELECT tenant_id,
  toStartOfHour(ts) AS bucket,
  protocol,
  exporter,
  src_addr,
  dst_addr,
  transport,
  ` + flowRollupRowIDExpr() + ` AS row_id,
  bytes_scaled,
  packets_scaled,
  toUInt64(1) AS flow_count
FROM ` + source
}

// createFlowRollupsSubjectMVDDL is the v5 materialized-view shape. The raw
// table is allowed to age out before the long-retention rollup, so the rollup
// must carry the exact identity values used by subject erasure. Keeping them in
// one Array(String) avoids widening every aggregate query while retaining the
// same case-insensitive matching semantics as raw rows.
func createFlowRollupsSubjectMVDDL(view, source, dest string) string {
	return `CREATE MATERIALIZED VIEW IF NOT EXISTS ` + view + ` TO ` + dest + ` AS
SELECT tenant_id,
  toStartOfHour(ts) AS bucket,
  protocol,
  exporter,
  src_addr,
  dst_addr,
  transport,
  ` + flowRollupRowIDExpr() + ` AS row_id,
  bytes_scaled,
  packets_scaled,
  toUInt64(1) AS flow_count,
  ` + flowSubjectValuesExpr() + ` AS subject_keys
FROM ` + source
}

func flowSubjectValuesExpr() string {
	return `[agent_id, exporter, src_addr, dst_addr, next_hop,
  src_as_name, dst_as_name, src_country, dst_country,
  toString(src_asn), toString(dst_asn)]`
}

func flowRollupRowIDExpr() string {
	return `if(row_id != '', row_id, concat('legacy:', toString(cityHash64(
  tenant_id, agent_id, exporter, toString(obs_domain), protocol, toString(ts), toString(start_ts),
  src_addr, dst_addr, toString(src_port), toString(dst_port), transport, net_type,
  toString(in_if), toString(out_if), toString(vlan), toString(tos), toString(tcp_flags), next_hop,
  toString(bytes), toString(packets), toString(sampling), toString(bytes_scaled), toString(packets_scaled),
  toString(src_asn), src_as_name, src_country, toString(dst_asn), dst_as_name, dst_country
))))`
}

// maxInsertChunk bounds the rows encoded into one INSERT request body
// (SCALE-008). The FlowBatch is agent-controlled, so a 1M-row batch is chunked
// into ~10k-row POSTs instead of one giant body.
const maxInsertChunk = 10_000

// Target is where one tenant's flows live (S-T2 siloed/hybrid isolation).
// The zero value is the shared (pooled) deployment store. Database routes to
// a per-tenant ClickHouse database; BaseURL pins a residency data plane.
type Target struct {
	BaseURL  string
	Database string
}

// TargetRouter resolves a tenant's flow-store target using the operation
// context. It must FAIL CLOSED: a routing error fails the operation rather than
// silently landing a siloed tenant's rows in the pooled table (the S-T2
// watch-out).
type TargetRouter func(ctx context.Context, tenantID string) (Target, error)

var chIdentRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// tableFor renders the routed table reference, refusing malformed database
// names (defense in depth — names derive from UUIDs, never user input).
func tableFor(t Target) (string, error) {
	if t.Database == "" {
		return sharedFlowsTable, nil
	}
	if !chIdentRe.MatchString(t.Database) {
		return "", fmt.Errorf("flowstore: refusing malformed database name %q", t.Database)
	}
	return t.Database + "." + sharedFlowsTable, nil
}

func rollupTableFor(t Target) (string, error) {
	if t.Database == "" {
		return sharedFlowRollupsTable, nil
	}
	if !chIdentRe.MatchString(t.Database) {
		return "", fmt.Errorf("flowstore: refusing malformed database name %q", t.Database)
	}
	return t.Database + "." + sharedFlowRollupsTable, nil
}

// ClickHouse persists flows over the ClickHouse HTTP interface (pathstore
// pattern: zero driver dependencies; https URL = TLS in transit).
type ClickHouse struct {
	explorerInterfaces ExplorerInterfaceSource
	explorerBudget     ExplorerBudget
	// conn is the shared ClickHouse transport (CODE-006): TLS-hardened client,
	// JSONEachRow decode, and a circuit breaker PER routed silo BaseURL
	// (SCALE-021 — one down silo never trips another), now owned by chclient.
	conn   *chclient.Conn
	base   string
	router TargetRouter // nil = everything pooled
	// tenantScoping (TENANT-102) attaches the per-request custom setting
	// SQL_probectl_tenant to every tenant-scoped read, so a row policy can
	// constrain the query path at the DB even if app-layer WHERE scoping is
	// bypassed. Off by default: it requires the operator to allow the
	// custom-settings prefix and install the reader policy (see
	// docs/security/tenant-isolation.md). When off, app-layer WHERE scoping
	// (always present) is the boundary.
	tenantScoping bool
	// reader (DPR-285) is the tenant-read lane: every tenant-scoped pooled
	// read runs on it as the reader login the setting-scoped row policy
	// binds, never as the control login (chclient.RouteRead).
	reader *chclient.Reader
	// readerUser (DPR-323) is the login EnsureReaderRowPolicy bound; the
	// per-tenant database scope (SiloReaderScope) binds the same one.
	readerUser string
	rows       rowsSeen
}

// WithReader attaches the reader lane (DPR-285): client must authenticate as
// the reader login EnsureReaderRowPolicy binds. With tenant scoping on and no
// reader, tenant reads fail closed (chclient.ErrReaderRequired).
func (c *ClickHouse) WithReader(client *http.Client) *ClickHouse {
	c.reader = chclient.NewReader(client, c.base)
	return c
}

// readerPolicyTables are the pooled tables the reader row policy covers: the
// live flows and rollups, plus the retained pre-dedup copy when a v2 dedup
// migration left one (it holds the same tenants' rows and the reader's
// default-database grant reaches it).
func (c *ClickHouse) readerPolicyTables(ctx context.Context) ([]string, error) {
	tables := []string{sharedFlowsTable, sharedFlowRollupsTable, sharedCounterHistoryTable, sharedCounterPollTable}
	ok, err := c.tableExists(ctx, "", preDedupName(sharedFlowsTable))
	if err != nil {
		return nil, fmt.Errorf("flowstore: pre-dedup probe: %w", err)
	}
	if ok {
		tables = append(tables, preDedupName(sharedFlowsTable))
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
		Plane: "flowstore", ReaderUser: readerUser, TenantSetting: tenantSettingName, Tables: tables,
	})
}

// SiloReaderScope (DPR-323) is this store's reader scope for per-tenant
// databases; scoped reports whether its tenant reads are scoped at all. A
// scoped store's per-tenant reads run as the reader login, so the silo
// provisioner installs this scope on every per-tenant database it creates.
func (c *ClickHouse) SiloReaderScope() (scope chclient.SiloScope, scoped bool) {
	return chclient.SiloScope{
		Plane: "flowstore", Control: c.conn, ControlBase: c.base, Reader: c.reader,
		ReaderUser: c.readerUser, TenantSetting: tenantSettingName,
	}, c.tenantScoping
}

// tenantSettingName is the ClickHouse custom setting carrying the request
// tenant; the reader row policy binds SELECTs to getSetting() of it.
const tenantSettingName = "SQL_probectl_tenant"

// WithTenantScoping enables per-request custom-setting tenant scoping on reads
// (TENANT-102). Call EnsureReaderRowPolicy on the reader user to make it
// enforcing.
// Tenant reads then run only on the reader lane (WithReader, DPR-285); without
// one they fail closed rather than run as the control login.
func (c *ClickHouse) WithTenantScoping(on bool) *ClickHouse { c.tenantScoping = on; return c }

// NewClickHouse connects, ensures the shared schema, and (when retentionDays
// > 0) applies the delete-TTL — idempotently, so repeated starts are safe.
// chMigrations is the flowstore's versioned ClickHouse schema (U-046),
// applied through internal/store/chmigrate with a server-side ledger.
// Shipped versions are immutable — schema changes are NEW versions with
// idempotent (IF NOT EXISTS / additive) statements.
func chMigrationsFor(table string) []chmigrate.Migration {
	rollupTable := strings.Replace(table, sharedFlowsTable, sharedFlowRollupsTable, 1)
	rollupView := strings.Replace(table, sharedFlowsTable, sharedFlowRollupsMV, 1)
	return []chmigrate.Migration{
		{Version: 1, Name: "create_flows", Statements: []string{createFlowsDDL(table)}},
		// CORRECT-002: rebuild the shared flows table into a dedup
		// ReplacingMergeTree keyed on row_id. Existing rows are carried over with
		// an empty row_id (they predate dedup); the RENAME is atomic in
		// ClickHouse, so reads never see a missing table. Fresh installs run v1
		// then v2 and end on the dedup shape; existing siloed tenant databases
		// use the same per-tenant ledger and catch-up path.
		{Version: 2, Name: "flows_dedup_replacingmergetree", Statements: []string{
			createFlowsDedupDDL(table + "_dedup"),
			"INSERT INTO " + table + "_dedup SELECT *, '' AS row_id FROM " + table,
			"RENAME TABLE " + table + " TO " + table + "_pre_dedup, " +
				table + "_dedup TO " + table,
		},
			// SCHEMA-001: the RENAME is flagged by the ClickHouse migration-gate.
			// It is data-PRESERVING (INSERT...SELECT copies every row first and the
			// v1 table is retained as _pre_dedup), so it is an annotated exception.
			Destructive:   true,
			Justification: "atomic dedup rebuild: rows are INSERT...SELECT-copied before the RENAME and the v1 table is kept as _pre_dedup — no data loss",
		},
		{Version: 3, Name: "hourly_flow_rollups", Statements: []string{
			createFlowRollupsDDL(rollupTable),
			createFlowRollupsMVDDL(rollupView, table, rollupTable),
		}},
		{Version: 4, Name: "legacy_flow_rollup_row_ids", Statements: []string{
			"DROP TABLE IF EXISTS " + rollupView,
			createFlowRollupsMVWithLegacyDDL(rollupView, table, rollupTable),
		},
			Destructive:   true,
			Justification: "recreate materialized view only; rollup destination data is preserved and legacy empty-row_id source rows are no longer skipped",
		},
		{Version: 5, Name: "flow_rollup_subject_keys", Statements: []string{
			"DROP TABLE IF EXISTS " + rollupView,
			"ALTER TABLE " + rollupTable + " ADD COLUMN IF NOT EXISTS subject_keys Array(String) DEFAULT []",
			flowRollupSubjectReplacementDeleteSQL(table, rollupTable),
			flowRollupSubjectBackfillSQL(table, rollupTable, ""),
			createFlowRollupsSubjectMVDDL(rollupView, table, rollupTable),
		},
			Destructive:   true,
			Justification: "replace only rollup rows whose raw source still exists, preserving aged-out history while backfilling subject keys; then recreate the materialized view",
		},
		fullRollupMigration(table, rollupTable, rollupView),
		routingCaptureMigration(table, rollupTable, rollupView),
		counterHistoryMigration(table),
		counterSpeedMigration(table),
		serviceAttributionMigration(table, rollupTable, rollupView),
		{Version: 11, Name: "flow_clock_basis", Statements: []string{
			"ALTER TABLE " + table + " ADD COLUMN IF NOT EXISTS clock_basis UInt8 DEFAULT 0",
		}},
		firstWriteMigration(table, rollupTable, rollupView),
	}
}

func chMigrations() []chmigrate.Migration { return chMigrationsFor(sharedFlowsTable) }

// CHMigrations exposes the flowstore's ClickHouse migration list to the
// migration-gate (SCHEMA-001) so destructive DDL on this telemetry store is
// linted in CI, not just at apply-time.
func CHMigrations() []chmigrate.Migration { return chMigrations() }

// chExec adapts the store's HTTP client (pooled base) to the chmigrate runner.
type chExec struct {
	c    *ClickHouse
	base string
}

func (e chExec) Exec(ctx context.Context, sql string, p chmigrate.Params) error {
	return e.c.exec(ctx, e.base, sql, chParams(p), nil)
}
func (e chExec) Query(ctx context.Context, sql string, p chmigrate.Params) ([]map[string]any, error) {
	return e.c.query(ctx, e.base, sql, chParams(p))
}

func NewClickHouse(rawURL string, retentionDays int) (*ClickHouse, error) {
	return NewClickHouseWithClient(rawURL, retentionDays, nil)
}

// NewClickHouseWithClient uses a caller-supplied hardened transport when the
// deployment authenticates ClickHouse without URL userinfo.
func NewClickHouseWithClient(rawURL string, retentionDays int, client *http.Client) (*ClickHouse, error) {
	c := &ClickHouse{base: strings.TrimRight(rawURL, "/"), conn: chclient.NewWithClient(client)}
	// Long enough for a migration that moves every tenant's day partitions.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// Versioned, ledger-recorded schema (U-046). The retention TTL below
	// stays a runtime ALTER: it is per-deployment configuration, not schema.
	if _, err := chmigrate.Apply(ctx, chExec{c: c}, "flowstore", chMigrations(), nil); err != nil {
		return nil, fmt.Errorf("flowstore: migrate: %w", err)
	}
	if err := c.applyRetention(ctx, "", sharedFlowsTable, retentionDays); err != nil {
		return nil, fmt.Errorf("flowstore: apply retention TTL: %w", err)
	}
	if err := c.configureFullRollupRetention(ctx, "", sharedFlowRollupsTable, retentionDays); err != nil {
		return nil, fmt.Errorf("flowstore: complete-input retention: %w", err)
	}
	return c, nil
}

// WithRouter installs the isolation router (S-T2; the main.go attach seam).
// nil keeps everything pooled.
func (c *ClickHouse) WithRouter(r TargetRouter) *ClickHouse {
	c.router = r
	return c
}

// route resolves one tenant's target (pooled when no router is installed).
func (c *ClickHouse) route(ctx context.Context, tenantID string) (Target, error) {
	if c.router == nil {
		return Target{}, nil
	}
	return c.router(ctx, tenantID)
}

// EnsureTenantDatabase creates/migrates a tenant's isolated database + flow
// table on its data plane (idempotent — the silo provisioner calls it at tenant
// provision and again on catch-up).
func (c *ClickHouse) EnsureTenantDatabase(ctx context.Context, t Target, retentionDays int) error {
	if t.Database == "" {
		return fmt.Errorf("flowstore: a tenant database name is required")
	}
	if !chIdentRe.MatchString(t.Database) {
		return fmt.Errorf("flowstore: refusing malformed database name %q", t.Database)
	}
	if err := c.exec(ctx, t.BaseURL, "CREATE DATABASE IF NOT EXISTS "+t.Database, nil, nil); err != nil {
		return fmt.Errorf("flowstore: create tenant database: %w", err)
	}
	table, err := tableFor(t)
	if err != nil {
		return err
	}
	if _, err := chmigrate.Apply(ctx, chExec{c: c, base: t.BaseURL}, "flowstore:"+t.Database, chMigrationsFor(table), nil); err != nil {
		return fmt.Errorf("flowstore: migrate tenant database: %w", err)
	}
	if err := c.applyRetention(ctx, t.BaseURL, table, retentionDays); err != nil {
		return fmt.Errorf("flowstore: tenant retention TTL: %w", err)
	}
	rollup, err := rollupTableFor(t)
	if err != nil {
		return err
	}
	if err := c.configureFullRollupRetention(ctx, t.BaseURL, rollup, retentionDays); err != nil {
		return fmt.Errorf("flowstore: tenant complete-input retention: %w", err)
	}
	return nil
}

// DropTenantDatabase removes a siloed tenant's database (offboard teardown).
// Idempotent: dropping an absent database succeeds.
func (c *ClickHouse) DropTenantDatabase(ctx context.Context, t Target) error {
	if t.Database == "" || !chIdentRe.MatchString(t.Database) {
		return fmt.Errorf("flowstore: refusing to drop malformed database name %q", t.Database)
	}
	return c.exec(ctx, t.BaseURL, "DROP DATABASE IF EXISTS "+t.Database, nil, nil)
}

// chRow is the JSONEachRow insert shape (times rendered as ClickHouse strings).
type chRow struct {
	Row
	TSStr       string `json:"ts"`
	StartStr    string `json:"start_ts"`
	RowID       string `json:"row_id"` // CORRECT-002 dedup key
	TimingBasis int32  `json:"clock_basis,omitempty"`
	FirstWrite  uint64 `json:"first_write"`
}

// Insert streams rows as JSONEachRow batches — one request per routed target
// per flush (pooled deployments keep exactly the old single-request path).
// Routing failures fail the batch (fail closed) rather than misfiling rows.
func (c *ClickHouse) Insert(ctx context.Context, rows []Row) error {
	if len(rows) == 0 {
		return nil
	}
	if err := validateInsertRows(rows); err != nil {
		return err
	}
	groups := map[Target][]Row{}
	for i := range rows {
		t, err := c.route(ctx, rows[i].TenantID)
		if err != nil {
			return fmt.Errorf("flowstore: route tenant %s: %w", rows[i].TenantID, err)
		}
		groups[t] = append(groups[t], rows[i])
	}
	for t, group := range groups {
		table, err := tableFor(t)
		if err != nil {
			return err
		}
		// SCALE-008: the FlowBatch size is agent-controlled, so a single Insert
		// must not encode the whole batch into one unbounded request body — chunk
		// it into bounded sub-batches (one POST each). Each chunk still benefits
		// from SCALE-006 async_insert part-coalescing.
		for start := 0; start < len(group); start += maxInsertChunk {
			end := start + maxInsertChunk
			if end > len(group) {
				end = len(group)
			}
			chunk := group[start:end]
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			written := firstWrite(time.Now())
			for i := range chunk {
				r := chRow{Row: chunk[i], FirstWrite: written,
					TSStr:       chunk[i].TS.UTC().Format("2006-01-02 15:04:05.000"),
					StartStr:    chunk[i].StartTS.UTC().Format("2006-01-02 15:04:05.000"),
					RowID:       flowRowID(chunk[i]), // CORRECT-002 dedup key
					TimingBasis: int32(chunk[i].ClockBasis)}
				if err := enc.Encode(r); err != nil {
					return fmt.Errorf("flowstore: encode row: %w", err)
				}
			}
			// SCALE-006: async_insert batches small high-frequency inserts
			// server-side into larger parts, so the flow plane's many small batches
			// don't mint a part per insert (the part-explosion that wedges
			// ClickHouse at NetFlow volumes). wait_for_async_insert keeps the call
			// synchronous-to-durable so the retry+DLQ contract (CORRECT-010) still
			// sees real failures. The server's own window is kept here: the consumer
			// stores all the flows that wait with one write (pipeline.handleBatch).
			insert := "INSERT INTO " + table + " SETTINGS async_insert=1, wait_for_async_insert=1 FORMAT JSONEachRow"
			if err := c.exec(ctx, t.BaseURL, insert, nil, &buf); err != nil {
				return err
			}
		}
	}
	return nil
}

// ErrNoTenant refuses any tenant-keyed ClickHouse operation without a tenant
// (U-026 defense in depth: the predicate can never be omitted by a caller).
var ErrNoTenant = errors.New("flowstore: tenant_id is required (refusing an unscoped ClickHouse query)")

// EnsureReaderRowPolicy installs the SETTING-SCOPED row policy (TENANT-102):
// the readerUser's SELECTs are constrained to rows whose tenant_id equals the
// per-request custom setting SQL_probectl_tenant. With the reader user's
// custom setting defaulting to ” server-side, an UNSET or dropped setting
// matches NO rows — fail closed. Production routes tenant data reads through
// this reader user (never the write/service user, which keeps full access for
// inserts + migrations); a compromised query path that omits the WHERE clause
// then still cannot cross tenants. See docs/security/tenant-isolation.md.
func (c *ClickHouse) EnsureReaderRowPolicy(ctx context.Context, readerUser string) error {
	if err := chValidUser(readerUser); err != nil {
		return fmt.Errorf("flowstore: reader user: %w", err)
	}
	tables, err := c.readerPolicyTables(ctx)
	if err != nil {
		return err
	}
	for _, table := range tables {
		// DPR-325: create-if-absent then ALTER, never OR REPLACE: the policy
		// stays in place while it converges (chclient.ReaderRowPolicyStatements).
		for _, ddl := range chclient.ReaderRowPolicyStatements("probectl_reader_scope", table, tenantSettingName, readerUser) {
			if err := c.exec(ctx, "", ddl, nil, nil); err != nil {
				return fmt.Errorf("flowstore: reader row policy: %w", err)
			}
		}
	}
	c.readerUser = readerUser
	return nil
}

// chUserRe is the shape a ClickHouse USER identifier may take in our DDL
// (identifiers cannot travel as bound parameters in any SQL dialect, so they
// are validated before quoting — fail closed on anything else).
var chUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$`)

func chValidUser(u string) error {
	if !chUserRe.MatchString(u) {
		return fmt.Errorf("refusing malformed ClickHouse user identifier %q", u)
	}
	return nil
}

// topDimension turns one already-validated enum into fixed SQL structure. The
// generic as_name facet groups by the destination with a source fallback, and
// port by the service's side (flowPortGroupKey); their filters match either side.
const (
	topASNameGroupExpr = "if(dst_as_name != '', dst_as_name, src_as_name)"
	topPortGroupExpr   = "if(src_port = 0 OR dst_port = 0, greatest(src_port, dst_port), least(src_port, dst_port))"
	topSiteGroupExpr   = "transform(exporter, JSONExtract({site_routers:String},'Array(String)'), JSONExtract({site_names:String},'Array(String)'), exporter)"
)

// siteDimension is the router's site, with the tenant's list bound as values.
func (q *TopQuery) siteDimension(params chParams) string {
	routers, names := make([]string, 0, len(q.Sites)), make([]string, 0, len(q.Sites))
	for _, router := range slices.Sorted(maps.Keys(q.Sites)) {
		if q.Sites[router] != "" {
			routers, names = append(routers, router), append(names, q.Sites[router])
		}
	}
	if len(routers) == 0 {
		return "exporter"
	}
	encodedRouters, _ := json.Marshal(routers) // strings always encode
	encodedNames, _ := json.Marshal(names)
	params["site_routers"], params["site_names"] = string(encodedRouters), string(encodedNames)
	return topSiteGroupExpr
}

func (q *TopQuery) dimension(params chParams) (key, detail, extra string) {
	if q.By == BySite {
		return q.siteDimension(params), "''", " AND exporter != ''"
	}
	return topDimension(q.By)
}

func topDimension(by string) (key, detail, extra string) {
	switch by {
	case BySrc:
		key, detail, extra = "src_addr", "''", " AND src_addr != ''"
	case ByDst:
		key, detail, extra = "dst_addr", "''", " AND dst_addr != ''"
	case ByPair:
		key, detail, extra = "src_addr", "dst_addr", " AND src_addr != ''"
	case BySrcASN:
		key, detail, extra = "toString(src_asn)", "src_as_name", " AND src_asn != 0"
	case ByDstASN:
		key, detail, extra = "toString(dst_asn)", "dst_as_name", " AND dst_asn != 0"
	case ByASName:
		key, detail, extra = topASNameGroupExpr, "''", " AND (src_as_name != '' OR dst_as_name != '')"
	case BySrcCountry:
		key, detail, extra = "src_country", "''", " AND src_country != ''"
	case ByDstCountry:
		key, detail, extra = "dst_country", "''", " AND dst_country != ''"
	case ByPort:
		key, detail, extra = "toString("+topPortGroupExpr+")", "''", " AND (src_port != 0 OR dst_port != 0)"
	case ByProtocol:
		key, detail, extra = "protocol", "''", " AND protocol != ''"
	case ByExporter:
		key, detail, extra = "exporter", "''", " AND exporter != ''"
	}
	return key, detail, extra
}

// addressFilterSQL compares an address column with one address, or with a network. A flow
// without an address is in no network, and ClickHouse refuses to parse an empty one.
func addressFilterSQL(column, param string, f Filter) string {
	if _, network := f.network(); network {
		return fmt.Sprintf(" AND %s!='' AND isIPAddressInRange(if(%s='','0.0.0.0',%s),{%s:String})", column, column, column, param)
	}
	return fmt.Sprintf(" AND %s={%s:String}", column, param)
}

// topFilterSQL appends exact-match predicates using typed ClickHouse bound
// parameters. No caller-controlled value or field name enters the SQL text.
func topFilterSQL(q *TopQuery, params chParams) string {
	var sql strings.Builder
	for i, filter := range q.Filters {
		name := fmt.Sprintf("filter_%d", i)
		params[name] = filter.Value
		switch filter.Field {
		case FilterSrc:
			sql.WriteString(addressFilterSQL("src_addr", name, filter))
		case FilterDst:
			sql.WriteString(addressFilterSQL("dst_addr", name, filter))
		case FilterSrcASN:
			fmt.Fprintf(&sql, " AND src_asn={%s:UInt32}", name)
		case FilterDstASN:
			fmt.Fprintf(&sql, " AND dst_asn={%s:UInt32}", name)
		case FilterASName:
			fmt.Fprintf(&sql, " AND (src_as_name={%s:String} OR dst_as_name={%s:String})", name, name)
		case FilterGroupASName:
			fmt.Fprintf(&sql, " AND "+topASNameGroupExpr+"={%s:String}", name)
		case FilterSrcCountry:
			fmt.Fprintf(&sql, " AND src_country={%s:String}", name)
		case FilterDstCountry:
			fmt.Fprintf(&sql, " AND dst_country={%s:String}", name)
		case FilterPort:
			fmt.Fprintf(&sql, " AND (src_port={%s:UInt16} OR dst_port={%s:UInt16})", name, name)
		case FilterGroupPort:
			fmt.Fprintf(&sql, " AND "+topPortGroupExpr+"={%s:UInt16}", name)
		case FilterProtocol:
			fmt.Fprintf(&sql, " AND protocol={%s:String}", name)
		case FilterExporter:
			fmt.Fprintf(&sql, " AND exporter={%s:String}", name)
		case FilterSite:
			fmt.Fprintf(&sql, " AND "+q.siteDimension(params)+"={%s:String}", name)
		}
	}
	return sql.String()
}

// topSQL builds the top-talkers query (tested: the WHERE must lead with
// tenant_id, and every VALUE travels as a bound parameter — only structure
// from validated enums/ints is rendered into the SQL text). once says which routers
// report the same traffic, so that it is counted once (onceSQL).
func topSQL(q TopQuery, table string, once counting) (string, chParams) {
	params := chParams{
		"tenant": q.TenantID,
		"since":  chTimeParam(q.Now.Add(-q.Window)),
		"until":  chTimeParam(q.Now),
	}
	key, detail, extra := q.dimension(params)
	filters := topFilterSQL(&q, params)
	// CORRECT-003: FINAL collapses the ReplacingMergeTree's redelivered-duplicate
	// rows (same sort key incl. row_id) BEFORE the sum(), so a redelivered NetFlow
	// batch is not double-counted — matching the eBPF store. Without FINAL the
	// pre-merge duplicates would each be summed.
	where := topWindowSQL + filters + extra
	source, sums, some, settings := topSource(q, table, where, "", once)
	sql := fmt.Sprintf(`SELECT %s AS k, %s AS d, %s FROM %s GROUP BY k, d%s ORDER BY b DESC, k ASC, d ASC LIMIT %d%s`, key, detail, sums, source, some, q.Limit, settings)
	return sql, params
}

const topWindowSQL = "tenant_id={tenant:String} AND ts >= {since:DateTime64(3)} AND ts <= {until:DateTime64(3)}"

// topSource names the rows of where that also fit selected, and how they add up. How many routers reported a group
// is counted over all of them, and what they reported over the rows that count.
func topSource(q TopQuery, table, where, selected string, once counting) (source, sums, some, settings string) {
	const routers = "uniqExactIf(trimBoth(exporter), notEmpty(trimBoth(exporter))) AS e"
	if len(once.row) == 0 {
		return table + " FINAL WHERE " + where + selected, "sum(bytes_scaled) AS b, sum(packets_scaled) AS p, count() AS f, " + routers, "", ""
	}
	return "(SELECT *, " + once.seen.onceSQL(once.row, table, where, onceStep(q.Window)) + " AS once FROM " + table + " FINAL WHERE " + where + selected + ")",
		"sumIf(bytes_scaled, once) AS b, sumIf(packets_scaled, once) AS p, countIf(once) AS f, " + routers, " HAVING f > 0", onceSettings
}

// TopTalkers runs the aggregation in ClickHouse, on the tenant's routed store.
func (c *ClickHouse) TopTalkers(ctx context.Context, q TopQuery) ([]TopRow, error) {
	if q.TenantID == "" {
		return nil, ErrNoTenant
	}
	if err := q.normalize(); err != nil {
		return nil, err
	}
	t, err := c.route(ctx, q.TenantID)
	if err != nil {
		return nil, err
	}
	table, err := tableFor(t)
	if err != nil {
		return nil, err
	}
	once, err := c.countingFor(ctx, t, &q, table)
	if err != nil {
		return nil, err
	}
	sql, params := topSQL(q, table, once)
	rows, err := c.queryScoped(ctx, t, q.TenantID, sql, params)
	if err != nil {
		return nil, err
	}
	out := make([]TopRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, TopRow{
			Key:           chToString(r["k"]),
			Detail:        chToString(r["d"]),
			Bytes:         chToUint64(r["b"]),
			Packets:       chToUint64(r["p"]),
			Flows:         chToUint64(r["f"]),
			ExporterCount: chToUint64(r["e"]),
		})
	}
	return out, nil
}

func topSeriesSQL(q TopQuery, table string, top []TopRow, once counting) (string, chParams) {
	params := chParams{
		"tenant": q.TenantID,
		"since":  chTimeParam(q.Now.Add(-q.Window)),
		"until":  chTimeParam(q.Now),
	}
	key, detail, extra := q.dimension(params)
	filters := topFilterSQL(&q, params)
	var selected strings.Builder
	selected.WriteString(" AND (")
	for i, row := range top[:seriesKeyLimit(top)] {
		if i > 0 {
			selected.WriteString(" OR ")
		}
		keyName := fmt.Sprintf("series_key_%d", i)
		detailName := fmt.Sprintf("series_detail_%d", i)
		params[keyName] = row.Key
		params[detailName] = row.Detail
		fmt.Fprintf(&selected, "(%s={%s:String} AND %s={%s:String})", key, keyName, detail, detailName)
	}
	selected.WriteString(")")
	secs := int64(q.Bucket / time.Second)
	// The rows that count are those of the table beside the chart, so what selected leaves out still has a say in it.
	source, sums, some, settings := topSource(q, table, topWindowSQL+filters+extra, selected.String(), once)
	sql := fmt.Sprintf(`SELECT toStartOfInterval(ts, INTERVAL %d second) AS t, %s AS k, %s AS d, %s FROM %s GROUP BY t, k, d%s ORDER BY t ASC, k ASC, d ASC%s`,
		secs, key, detail, sums, source, some, settings)
	return sql, params
}

// TopSeries returns time buckets for the already-ranked top contributors. It
// reuses the exact tenant/window/filter boundary from TopTalkers and caps the
// selected keys before building the bound predicate list.
func (c *ClickHouse) TopSeries(ctx context.Context, q TopQuery, top []TopRow) ([]SeriesPoint, error) {
	if q.TenantID == "" {
		return nil, ErrNoTenant
	}
	if err := q.normalize(); err != nil {
		return nil, err
	}
	if seriesKeyLimit(top) == 0 {
		return []SeriesPoint{}, nil
	}
	t, err := c.route(ctx, q.TenantID)
	if err != nil {
		return nil, err
	}
	table, err := tableFor(t)
	if err != nil {
		return nil, err
	}
	once, err := c.countingFor(ctx, t, &q, table)
	if err != nil {
		return nil, err
	}
	sql, params := topSeriesSQL(q, table, top, once)
	rows, err := c.queryScoped(ctx, t, q.TenantID, sql, params)
	if err != nil {
		return nil, err
	}
	out := make([]SeriesPoint, 0, len(rows))
	for _, r := range rows {
		out = append(out, SeriesPoint{
			TS:            chParseTime(chToString(r["t"])),
			Key:           chToString(r["k"]),
			Detail:        chToString(r["d"]),
			Bytes:         chToUint64(r["b"]),
			Packets:       chToUint64(r["p"]),
			Flows:         chToUint64(r["f"]),
			ExporterCount: chToUint64(r["e"]),
		})
	}
	return out, nil
}

// MeasuredFrom implements Store. A flow of the day before settles it and is quick to find; only
// without one is the tenant's very first flow looked up, which the table's order makes quick too.
func (c *ClickHouse) MeasuredFrom(ctx context.Context, tenantID string, since time.Time) (time.Time, error) {
	if tenantID == "" {
		return time.Time{}, ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return time.Time{}, err
	}
	table, err := tableFor(t)
	if err != nil {
		return time.Time{}, err
	}
	params := chParams{"tenant": tenantID, "since": chTimeParam(since), "day_before": chTimeParam(since.Add(-24 * time.Hour))}
	for _, which := range []string{"AND ts>={day_before:DateTime64(3)} AND ts<{since:DateTime64(3)} LIMIT 1", "ORDER BY ts LIMIT 1"} {
		rows, err := c.queryScoped(ctx, t, tenantID, "SELECT ts FROM "+table+" WHERE tenant_id={tenant:String} "+which, params)
		if err != nil {
			return time.Time{}, err
		}
		if len(rows) == 0 {
			continue
		}
		first := chParseTime(chToString(rows[0]["ts"]))
		if first.Before(since) {
			return since, nil
		}
		return first, nil
	}
	return time.Time{}, nil
}

// HourlyRollup is one long-retention, downsampled flow bucket.
type HourlyRollup struct {
	Bucket    time.Time `json:"bucket"`
	Protocol  string    `json:"protocol"`
	Exporter  string    `json:"exporter"`
	Transport string    `json:"transport"`
	Bytes     uint64    `json:"bytes"`
	Packets   uint64    `json:"packets"`
	Flows     uint64    `json:"flows"`
}

// backfillRollups appends still-retained input for one tenant/window. The
// destination deduplicates by stable row identity. Never clear the time window:
// older rollups may be the only remaining copy after raw retention (DPR-412).
func (c *ClickHouse) backfillRollups(ctx context.Context, tenantID string, from, to time.Time) error {
	if tenantID == "" {
		return ErrNoTenant
	}
	if !to.After(from) {
		return errors.New("flowstore: rollup backfill requires to > from")
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return err
	}
	table, err := tableFor(t)
	if err != nil {
		return err
	}
	rollup, err := rollupTableFor(t)
	if err != nil {
		return err
	}
	p := chParams{"tenant": tenantID, "from": chTimeParam(from), "to": chTimeParam(to)}
	return c.exec(ctx, t.BaseURL, fullRollupBackfillSQL(table, rollup), p, nil)
}

func flowRollupBackfillSQL(table, rollup string) string {
	return flowRollupSubjectBackfillSQL(table, rollup,
		"WHERE tenant_id={tenant:String} AND ts >= {from:DateTime64(3)} AND ts < {to:DateTime64(3)}")
}

func flowRollupSubjectBackfillSQL(table, rollup, where string) string {
	// Do not SELECT ... FINAL here: migrated v2 legacy rows share empty row_id, so
	// FINAL can collapse them before the legacy row id below preserves identity.
	return `INSERT INTO ` + rollup + ` (
  tenant_id, bucket, protocol, exporter, src_addr, dst_addr, transport,
  row_id, bytes_scaled, packets_scaled, flow_count, subject_keys
)
SELECT tenant_id,
  toStartOfHour(ts) AS bucket,
  protocol,
  exporter,
  src_addr,
  dst_addr,
  transport,
  ` + flowRollupRowIDExpr() + ` AS row_id,
  bytes_scaled,
  packets_scaled,
  toUInt64(1) AS flow_count,
  ` + flowSubjectValuesExpr() + ` AS subject_keys
FROM ` + table + `
` + where
}

func flowRollupSubjectReplacementDeleteSQL(table, rollup string) string {
	return `DELETE FROM ` + rollup + `
WHERE (tenant_id, row_id) IN (
  SELECT tenant_id, ` + flowRollupRowIDExpr() + ` AS row_id FROM ` + table + `
) SETTINGS mutations_sync=2`
}

// hourlyRollups reads tenant-scoped long-retention flow summaries.
func (c *ClickHouse) hourlyRollups(ctx context.Context, tenantID string, from, to time.Time) ([]HourlyRollup, error) {
	if tenantID == "" {
		return nil, ErrNoTenant
	}
	if !to.After(from) {
		return nil, errors.New("flowstore: rollup query requires to > from")
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	rollup, err := rollupTableFor(t)
	if err != nil {
		return nil, err
	}
	rows, err := c.queryScoped(ctx, t, tenantID,
		`SELECT bucket, protocol, exporter, transport,
  sum(bytes_scaled) AS bytes_scaled,
  sum(packets_scaled) AS packets_scaled,
  sum(flow_count) AS flow_count
FROM `+rollup+`
FINAL WHERE tenant_id={tenant:String} AND bucket >= {from:DateTime64(3)} AND bucket < {to:DateTime64(3)}
GROUP BY bucket, protocol, exporter, transport
ORDER BY bucket, protocol, exporter, transport`,
		chParams{"tenant": tenantID, "from": chTimeParam(from), "to": chTimeParam(to)})
	if err != nil {
		return nil, err
	}
	out := make([]HourlyRollup, 0, len(rows))
	for _, r := range rows {
		out = append(out, HourlyRollup{
			Bucket:    chParseTime(chToString(r["bucket"])),
			Protocol:  chToString(r["protocol"]),
			Exporter:  chToString(r["exporter"]),
			Transport: chToString(r["transport"]),
			Bytes:     chToUint64(r["bytes_scaled"]),
			Packets:   chToUint64(r["packets_scaled"]),
			Flows:     chToUint64(r["flow_count"]),
		})
	}
	return out, nil
}

// PartPressure summarizes active MergeTree pressure for the shared flow table.
// The scale gate reads this before/after a run so a write path that creates an
// unbounded part storm fails visibly instead of hiding behind row completeness.
type PartPressure struct {
	ActiveParts int
	Rows        uint64
	BytesOnDisk uint64
	MaxLevel    uint64
}

// PartPressure returns active-part and merge-level pressure for the pooled
// flow table. It is intentionally table-scoped, not tenant-scoped: ClickHouse
// tracks parts per table/partition, and the gate compares before/after deltas
// for the run's unique tenant namespace.
func (c *ClickHouse) PartPressure(ctx context.Context) (PartPressure, error) {
	rows, err := c.query(ctx, "", `SELECT count() AS active_parts, ifNull(sum(rows), 0) AS total_rows, ifNull(sum(bytes_on_disk), 0) AS bytes_on_disk, ifNull(max(level), 0) AS max_level FROM system.parts WHERE active AND database=currentDatabase() AND table={table:String}`,
		chParams{"table": sharedFlowsTable})
	if err != nil {
		return PartPressure{}, err
	}
	if len(rows) == 0 {
		return PartPressure{}, nil
	}
	r := rows[0]
	return PartPressure{
		ActiveParts: int(chToFloat(r["active_parts"])),
		Rows:        chToUint64(r["total_rows"]),
		BytesOnDisk: chToUint64(r["bytes_on_disk"]),
		MaxLevel:    chToUint64(r["max_level"]),
	}, nil
}

// capacitySQL buckets throughput per exporter/interface in ClickHouse. All
// values are bound parameters; iface/secs/table are validated structure.
func capacitySQL(q CapacityQuery, table string) (string, chParams) {
	iface := "in_if"
	if q.Direction == "out" {
		iface = "out_if"
	}
	secs := int64(q.Bucket / time.Second)
	params := chParams{
		"tenant": q.TenantID,
		"since":  chTimeParam(q.Now.Add(-q.Window)),
		"until":  chTimeParam(q.Now),
	}
	exporterFilter := ""
	if q.Exporter != "" {
		exporterFilter = " AND exporter={exporter:String}"
		params["exporter"] = q.Exporter
	}
	// CORRECT-003: FINAL dedups redelivered rows before the throughput sum, so a
	// redelivered batch doesn't inflate capacity (eBPF-store parity).
	sql := fmt.Sprintf(
		`SELECT exporter, %s AS iface, toStartOfInterval(ts, INTERVAL %d second) AS t, `+
			`sum(bytes_scaled)*8/%d AS bps, sum(packets_scaled)/%d AS pps `+
			`FROM %s FINAL WHERE tenant_id={tenant:String} AND ts >= {since:DateTime64(3)} AND ts <= {until:DateTime64(3)}%s `+
			`GROUP BY exporter, iface, t ORDER BY t, exporter, iface`,
		iface, secs, secs, secs, table, exporterFilter)
	return sql, params
}

// Capacity runs the bucket aggregation in ClickHouse, on the routed store.
func (c *ClickHouse) Capacity(ctx context.Context, q CapacityQuery) ([]CapacityPoint, error) {
	if q.TenantID == "" {
		return nil, ErrNoTenant
	}
	if err := q.normalize(); err != nil {
		return nil, err
	}
	t, err := c.route(ctx, q.TenantID)
	if err != nil {
		return nil, err
	}
	table, err := tableFor(t)
	if err != nil {
		return nil, err
	}
	sql, params := capacitySQL(q, table)
	rows, err := c.queryScoped(ctx, t, q.TenantID, sql, params)
	if err != nil {
		return nil, err
	}
	out := make([]CapacityPoint, 0, len(rows))
	for _, r := range rows {
		out = append(out, CapacityPoint{
			TS:       chParseTime(chToString(r["t"])),
			Exporter: chToString(r["exporter"]),
			Iface:    uint32(chToFloat(r["iface"])),
			Bps:      chToFloat(r["bps"]),
			Pps:      chToFloat(r["pps"]),
		})
	}
	return out, nil
}

// preDedupName is the data-preserving copy a dedup migration retains
// (v2 RENAMEs <table> TO <table>_pre_dedup and keeps it). Erasure must reach
// this copy too (TEN-03): it holds the same per-tenant rows, so a deletion
// that skipped it would leave a tenant's data behind while the deletion
// attestation reported verified_zero.
func preDedupName(table string) string { return table + "_pre_dedup" }

// rawTables lists every table that holds raw flows: the live one and the copy
// the dedup migration left behind.
func (c *ClickHouse) rawTables(ctx context.Context, base, table string) ([]string, error) {
	ok, err := c.tableExists(ctx, base, preDedupName(table))
	if err != nil {
		return nil, fmt.Errorf("flowstore: pre-dedup probe: %w", err)
	}
	if ok {
		return []string{table, preDedupName(table)}, nil
	}
	return []string{table}, nil
}

// applyRetention sets the deployment's retention on every raw table. Zero days
// leaves the tables as they are.
func (c *ClickHouse) applyRetention(ctx context.Context, base, table string, days int) error {
	if days <= 0 {
		return nil
	}
	tables, err := c.rawTables(ctx, base, table)
	if err != nil {
		return err
	}
	for _, table := range tables {
		if err := c.exec(ctx, base, fmt.Sprintf("ALTER TABLE %s MODIFY TTL toDateTime(ts) + INTERVAL %d DAY DELETE", table, days), nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// tableExists reports whether table (optionally db-qualified) exists on base.
// A fresh install that never ran the dedup migration has no _pre_dedup copy,
// and DELETE on a missing table errors — so erasure probes first.
func (c *ClickHouse) tableExists(ctx context.Context, base, table string) (bool, error) {
	rows, err := c.query(ctx, base, "EXISTS TABLE "+table, chParams{})
	if err != nil {
		return false, err
	}
	return len(rows) > 0 && chToUint64(rows[0]["result"]) == 1, nil
}

// DeleteTenant removes EVERY flow of one tenant. A siloed tenant's database
// is DROPPED (the whole container — including any _pre_dedup copy); pooled
// tenants get a synchronous lightweight-delete mutation (mutations_sync=2 —
// the call returns only when the rows are gone, so the returned
// remaining-count is a real verification), applied to the live flows+rollup
// tables AND the retained pre-dedup flows copy (TEN-03).
func (c *ClickHouse) DeleteTenant(ctx context.Context, tenantID string) (int64, error) {
	if tenantID == "" {
		return 0, ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return -1, err
	}
	if t.Database != "" { // siloed/hybrid: drop the per-tenant database
		if err := c.DropTenantDatabase(ctx, t); err != nil {
			return -1, err
		}
		return 0, nil
	}
	tables := []string{sharedFlowsTable, sharedFlowRollupsTable}
	// TEN-03: a v2 dedup migration RENAMEs the v1 flows table to
	// probectl_flows_pre_dedup and retains it with every tenant's pre-dedup
	// rows. Erase this tenant's rows there too and count them, so verified_zero
	// cannot report Complete while the tenant's data survives in the retained
	// copy. (The rollup table has no pre-dedup copy.)
	if ok, err := c.tableExists(ctx, t.BaseURL, preDedupName(sharedFlowsTable)); err != nil {
		return -1, fmt.Errorf("flowstore: delete tenant: pre-dedup probe: %w", err)
	} else if ok {
		tables = append(tables, preDedupName(sharedFlowsTable))
	}
	for _, table := range tables {
		if err := c.exec(ctx, t.BaseURL,
			"DELETE FROM "+table+" WHERE tenant_id={tenant:String} SETTINGS mutations_sync=2",
			chParams{"tenant": tenantID}, nil); err != nil {
			return -1, fmt.Errorf("flowstore: delete tenant: %w", err)
		}
	}
	// DPR-285: erasure verification stays on the control connection, so the
	// count sees every row the control login wrote, independent of the reader
	// policy (a policy that hid rows could never fake a verified zero).
	var remaining int64
	for _, table := range tables {
		rows, err := c.query(ctx, t.BaseURL,
			"SELECT count() AS n FROM "+table+" WHERE tenant_id={tenant:String}",
			chParams{"tenant": tenantID})
		if err != nil {
			return -1, err
		}
		if len(rows) > 0 {
			remaining += chCount(rows[0]["n"])
		}
	}
	return remaining, nil
}

// DeleteSubject removes one tenant's flow rows that mention subject in
// identity-like flow fields, then verifies the same tenant+subject predicate
// reads zero. Siloed tenants use their routed per-tenant table; pooled tenants
// keep tenant_id as the outermost predicate.
func (c *ClickHouse) DeleteSubject(ctx context.Context, tenantID, subject string) (deleted, remaining int64, err error) {
	if tenantID == "" {
		return 0, -1, ErrNoTenant
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return 0, -1, nil
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return 0, -1, err
	}
	table, err := tableFor(t)
	if err != nil {
		return 0, -1, err
	}
	p := chParams{"tenant": tenantID, "subject": subject}
	// TEN-03: DeleteSubject keeps the database (even for siloed tenants), so the
	// retained pre-dedup flows copy is not otherwise erased. Include it when a
	// dedup migration created it (pooled: probectl_flows_pre_dedup; siloed:
	// <db>.probectl_flows_pre_dedup — tableFor already qualifies `table`).
	subjectTables := []string{table}
	if ok, err := c.tableExists(ctx, t.BaseURL, preDedupName(table)); err != nil {
		return 0, -1, fmt.Errorf("flowstore: delete subject: pre-dedup probe: %w", err)
	} else if ok {
		subjectTables = append(subjectTables, preDedupName(table))
	}
	var before int64
	for _, tb := range subjectTables {
		n, err := c.countSubject(ctx, t.BaseURL, tb, p)
		if err != nil {
			return 0, -1, err
		}
		before += n
	}
	for _, tb := range subjectTables {
		if err := c.exec(ctx, t.BaseURL,
			"DELETE FROM "+tb+" WHERE "+flowSubjectPredicate()+" SETTINGS mutations_sync=2", p, nil); err != nil {
			return 0, -1, fmt.Errorf("flowstore: delete subject: %w", err)
		}
	}
	if rollup, rerr := rollupTableFor(t); rerr != nil {
		return 0, -1, rerr
	} else if err := c.exec(ctx, t.BaseURL,
		"DELETE FROM "+rollup+" WHERE "+flowRollupSubjectPredicate()+" SETTINGS mutations_sync=2", p, nil); err != nil {
		return 0, -1, fmt.Errorf("flowstore: delete subject rollups: %w", err)
	}
	remaining = 0
	for _, tb := range subjectTables {
		n, err := c.countSubject(ctx, t.BaseURL, tb, p)
		if err != nil {
			return 0, -1, err
		}
		remaining += n
	}
	rawRemaining := remaining
	rollup, err := rollupTableFor(t)
	if err != nil {
		return 0, -1, err
	}
	rows, err := c.query(ctx, t.BaseURL, "SELECT count() AS n FROM "+rollup+" WHERE "+flowRollupSubjectPredicate(), p)
	if err != nil {
		return 0, -1, err
	}
	if len(rows) > 0 {
		remaining += chCount(rows[0]["n"])
	}
	return before - rawRemaining, remaining, nil
}

// HasTenantBefore checks the policy-bound reader lane for raw rows or retained
// rollup inputs that the next retention mutation would remove.
func (c *ClickHouse) HasTenantBefore(ctx context.Context, tenantID string, cutoff time.Time) (bool, error) {
	if tenantID == "" {
		return false, ErrNoTenant
	}
	target, err := c.route(ctx, tenantID)
	if err != nil {
		return false, err
	}
	table, err := tableFor(target)
	if err != nil {
		return false, err
	}
	rows, err := c.queryScoped(ctx, target, tenantID,
		"SELECT 1 AS present FROM "+table+" WHERE tenant_id={tenant:String} AND ts < {cutoff:DateTime64(3)} LIMIT 1",
		chParams{"tenant": tenantID, "cutoff": chTimeParam(cutoff)})
	if err != nil {
		return false, err
	}
	if len(rows) > 0 {
		return true, nil
	}
	rollup, err := rollupTableFor(target)
	if err != nil {
		return false, err
	}
	rows, err = c.queryScoped(ctx, target, tenantID,
		"SELECT 1 AS present FROM "+rollup+" WHERE tenant_id={tenant:String} AND coverage_version=1 AND ts < {cutoff:DateTime64(3)} LIMIT 1",
		chParams{"tenant": tenantID, "cutoff": chTimeParam(cutoff)})
	if err != nil {
		return false, err
	}
	return len(rows) > 0, nil
}

// DeleteTenantBefore removes one tenant's flows older than cutoff (S-T5
// per-tenant retention), on the tenant's routed store.
func (c *ClickHouse) DeleteTenantBefore(ctx context.Context, tenantID string, cutoff time.Time) error {
	if tenantID == "" {
		return ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return err
	}
	table, err := tableFor(t)
	if err != nil {
		return err
	}
	if err := c.expireCompleteRollupInputs(ctx, t, tenantID, cutoff); err != nil {
		return err
	}
	tables, err := c.rawTables(ctx, t.BaseURL, table)
	if err != nil {
		return err
	}
	for _, table := range tables {
		if err := c.exec(ctx, t.BaseURL,
			"DELETE FROM "+table+" WHERE tenant_id={tenant:String} AND ts < {cutoff:DateTime64(3)} SETTINGS mutations_sync=2",
			chParams{"tenant": tenantID, "cutoff": chTimeParam(cutoff)}, nil); err != nil {
			return err
		}
	}
	return nil
}

// ExportTenant streams one tenant's flows as JSON Lines into w, straight from
// the ClickHouse HTTP response (no buffering — exports can be large).
func (c *ClickHouse) ExportTenant(ctx context.Context, tenantID string, w io.Writer) (int64, error) {
	if tenantID == "" {
		return 0, ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	table, err := tableFor(t)
	if err != nil {
		return 0, err
	}
	// DPR-285: a tenant export is a tenant read, so it rides the reader lane.
	lane, err := c.readLane(t, tenantID)
	if err != nil {
		return 0, err
	}
	sql := "SELECT * FROM " + table + " WHERE tenant_id={tenant:String} ORDER BY ts FORMAT JSONEachRow"
	u := c.laneBase(lane, t.BaseURL) + "/?query=" + url.QueryEscape(sql) + chParams{"tenant": tenantID}.qs()
	if c.tenantScoping {
		u += "&" + tenantSettingName + "=" + url.QueryEscape(tenantID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	resp, err := lane.Conn.Do(lane.Key, req)
	if err != nil {
		return 0, fmt.Errorf("flowstore: export: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("flowstore: export status %d: %s", resp.StatusCode, b)
	}
	// The manifest counts the rows this stream carried. A second count()
	// query after the stream raced live ingest: flows that landed in between
	// made the manifest claim rows the export did not contain (DPR-287).
	return chclient.CopyRows(w, resp.Body)
}

// countSubject is DSAR erasure verification: the control connection, for the
// same reason as DeleteTenant's count (DPR-285).
func (c *ClickHouse) countSubject(ctx context.Context, baseURL, table string, p chParams) (int64, error) {
	rows, err := c.query(ctx, baseURL,
		"SELECT count() AS n FROM "+table+" WHERE "+flowSubjectPredicate(), p)
	if err != nil {
		return -1, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return chCount(rows[0]["n"]), nil
}

// flowSubjectPredicate matches one tenant's flow rows whose identity-bearing
// columns EXACTLY equal the DSAR subject (TEN-05). The previous substring match
// (positionCaseInsensitive ... > 0) over-matched: subject "10.0.0.1" also hit
// "10.0.0.10" and "110.0.0.1", so a single-subject export or erase leaked or
// destroyed other subjects' rows. Every column here is a structured identity
// (address, agent/exporter id, AS name/number, country code), so exact, field-
// typed equality is the correct comparison; no free-text column is scanned
// (docs/guardrails.md G7-1).
func flowSubjectPredicate() string {
	return `tenant_id={tenant:String} AND (
agent_id = {subject:String} OR
exporter = {subject:String} OR
src_addr = {subject:String} OR
dst_addr = {subject:String} OR
next_hop = {subject:String} OR
src_as_name = {subject:String} OR
dst_as_name = {subject:String} OR
src_country = {subject:String} OR
dst_country = {subject:String} OR
toString(src_asn) = {subject:String} OR
toString(dst_asn) = {subject:String})`
}

func flowRollupSubjectPredicate() string {
	// subject_keys is the Array(String) of the same identity columns, so an
	// exact array-membership test mirrors flowSubjectPredicate's per-column
	// equality instead of the previous positionCaseInsensitive substring scan
	// that over-matched neighboring addresses (TEN-05).
	return `tenant_id={tenant:String} AND has(subject_keys, {subject:String})`
}

// Anomalies fetches the capacity series and applies the shared detector, so
// ClickHouse and Memory flag identically.
func (c *ClickHouse) Anomalies(ctx context.Context, q AnomalyQuery) ([]Anomaly, error) {
	if err := q.normalize(); err != nil {
		return nil, err
	}
	series, err := c.Capacity(ctx, q.capacityQuery())
	if err != nil {
		return nil, err
	}
	return detectAnomalies(series, q), nil
}

// Close is a no-op (the HTTP client needs no teardown).
func (c *ClickHouse) Close() error { return nil }

// --- HTTP plumbing (pathstore pattern) ---------------------------------------

// baseFor picks the data-plane endpoint ("" = the deployment default).
func (c *ClickHouse) baseFor(base string) string {
	if base == "" {
		return c.base
	}
	return strings.TrimRight(base, "/")
}

// breakerFor returns the circuit breaker for a routed endpoint (SCALE-021).
// The pooled default ("") uses the long-lived c.breaker; each siloed BaseURL
// gets its own breaker so one silo's outage can't trip another's writes
// (now owned by chclient — CODE-006).

// chParams carries SERVER-BOUND query parameters (SEC-005/TENANT-108): each
// key k is sent as the HTTP parameter param_k and bound by ClickHouse to the
// {k:Type} placeholder in the SQL. Values never enter the SQL text — a value
// like "x' OR '1'='1" is data, not syntax, no client-side escaping involved.
type chParams map[string]string

// qs renders the param_* query-string suffix ("" for no params).
func (p chParams) qs() string {
	if len(p) == 0 {
		return ""
	}
	var sb strings.Builder
	for k, v := range p {
		sb.WriteString("&param_")
		sb.WriteString(url.QueryEscape(k))
		sb.WriteString("=")
		sb.WriteString(url.QueryEscape(v))
	}
	return sb.String()
}

// chTimeParam renders a time for a {x:DateTime64(3)} bound parameter.
func chTimeParam(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") }

// queryScoped runs one tenant read (TENANT-102, DPR-285, DPR-323). With scoping
// on, every tenant read, pooled or of a routed per-tenant database, runs on
// the reader lane as the reader login, carrying the per-request tenant setting
// the reader row policy filters on (chclient.RouteRead, chclient.SiloScope).
func (c *ClickHouse) queryScoped(ctx context.Context, t Target, tenantID, sql string, p chParams) ([]map[string]any, error) {
	lane, err := c.readLane(t, tenantID)
	if err != nil {
		return nil, err
	}
	u := c.laneBase(lane, t.BaseURL) + "/?query=" + url.QueryEscape(sql+" FORMAT JSONEachRow") + p.qs()
	if c.tenantScoping && tenantID != "" {
		u += "&" + tenantSettingName + "=" + url.QueryEscape(tenantID)
	}
	return c.doQuery(ctx, lane.Conn, lane.Key, u)
}

// query runs an operational read as the control login (migration ledger,
// table probes, part pressure, erasure verification) — never a read whose
// rows are served to a tenant.
func (c *ClickHouse) query(ctx context.Context, base, sql string, p chParams) ([]map[string]any, error) {
	return c.doQuery(ctx, c.conn, base, c.baseFor(base)+"/?query="+url.QueryEscape(sql+" FORMAT JSONEachRow")+p.qs())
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

func (c *ClickHouse) doQuery(ctx context.Context, conn *chclient.Conn, base, u string) ([]map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := conn.Do(base, req)
	if err != nil {
		return nil, fmt.Errorf("flowstore: clickhouse query: %w", err)
	}
	defer resp.Body.Close()
	// RED-003a/SCALE-001: bound the response read — a huge/malicious ClickHouse
	// body must not be buffered unbounded (all-tenant memory DoS). On overflow
	// this fails closed (ErrResponseTooLarge) instead of allocating the body.
	body, err := chclient.ReadResponseBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("flowstore: clickhouse query: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("flowstore: clickhouse query status %d: %s", resp.StatusCode, body)
	}
	return chclient.Decode(body)
}

func (c *ClickHouse) exec(ctx context.Context, base, query string, p chParams, body io.Reader) error {
	u := c.baseFor(base) + "/?query=" + url.QueryEscape(query) + p.qs()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, body)
	if err != nil {
		return err
	}
	resp, err := c.conn.Do(base, req)
	if err != nil {
		return fmt.Errorf("flowstore: clickhouse request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("flowstore: clickhouse status %d: %s", resp.StatusCode, b)
	}
	return nil
}

// BreakerStats exposes the storage breaker state (U-078 fallback metrics).
func (c *ClickHouse) BreakerStats() breaker.Stats { return c.conn.Stats() }

// chParseTime parses ClickHouse DateTime / DateTime64 strings.
func chParseTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// chToString / chToFloat / chToUint64 coerce JSONEachRow cells (shared via chclient, CODE-006).
func chToString(v any) string { return chclient.String(v) }
func chToFloat(v any) float64 { return chclient.Float(v) }
func chToUint64(v any) uint64 { return chclient.Uint64(v) }

// chCount reads a count() cell as int64. A UInt64 count above math.MaxInt64 is
// capped there instead of wrapping negative; no real count gets near it, but
// the bound is what makes the narrowing safe.
func chCount(v any) int64 {
	n := chToUint64(v)
	if n > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(n)
}
