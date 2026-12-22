// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pathstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/breaker"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store/chclient"
	"github.com/ctlplne/probectl/internal/store/chmigrate"
)

// (tenant_id, day) is the partition key (Sprint 16, SCALE-006 — the flowstore
// pattern): a tenant's path data is physically separated (docs/architecture.md) AND
// the retention TTL drops whole day-parts cheaply instead of mutating rows.
// tenant_id leads every ORDER BY so tenant-scoped reads prune by it.
const (
	hopsTable         = "probectl_path_hops2"
	linksTable        = "probectl_path_links2"
	hopsRollupsTable  = "probectl_path_hops_rollups_hour"
	linksRollupsTable = "probectl_path_links_rollups_hour"
	hopsRollupsMV     = "probectl_path_hops_rollups_hour_mv"
	linksRollupsMV    = "probectl_path_links_rollups_hour_mv"
)

// createHopsFor / createLinksFor render the v2 (day-partitioned) shape for an
// arbitrary (possibly database-qualified) table name, including siloed
// tenants' per-tenant database tables (TENANT-001).
func createHopsFor(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String, path_id String, target String, target_ip String, mode String,
  ts DateTime64(3), ttl UInt8, responder String,
  sent UInt32, received UInt32, loss_ratio Float64,
  rtt_min_ms Float64, rtt_avg_ms Float64, rtt_max_ms Float64,
  mpls_labels Array(UInt32)
) ENGINE = MergeTree PARTITION BY (tenant_id, toYYYYMMDD(ts)) ORDER BY (tenant_id, target, ts, ttl, responder)`
}

func createLinksFor(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String, path_id String, target String, ts DateTime64(3),
  ttl UInt8, from_ip String, to_ip String
) ENGINE = MergeTree PARTITION BY (tenant_id, toYYYYMMDD(ts)) ORDER BY (tenant_id, target, ts, ttl, from_ip, to_ip)`
}

func createHopsRollupsFor(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String,
  bucket DateTime,
  target String,
  mode LowCardinality(String),
  ttl UInt8,
  responder String,
  samples UInt64,
  sent UInt64,
  received UInt64,
  loss_sum Float64,
  rtt_avg_sum_ms Float64
) ENGINE = SummingMergeTree
PARTITION BY (tenant_id, toYYYYMMDD(bucket))
ORDER BY (tenant_id, bucket, target, mode, ttl, responder)`
}

func createLinksRollupsFor(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String,
  bucket DateTime,
  target String,
  ttl UInt8,
  from_ip String,
  to_ip String,
  link_count UInt64
) ENGINE = SummingMergeTree
PARTITION BY (tenant_id, toYYYYMMDD(bucket))
ORDER BY (tenant_id, bucket, target, ttl, from_ip, to_ip)`
}

func createHopsRollupsMVFor(view, source, dest string) string {
	return `CREATE MATERIALIZED VIEW IF NOT EXISTS ` + view + ` TO ` + dest + ` AS
SELECT tenant_id,
  toStartOfHour(ts) AS bucket,
  target,
  mode,
  ttl,
  responder,
  count() AS samples,
  sum(sent) AS sent,
  sum(received) AS received,
  sum(loss_ratio) AS loss_sum,
  sum(rtt_avg_ms) AS rtt_avg_sum_ms
FROM ` + source + `
GROUP BY tenant_id, bucket, target, mode, ttl, responder`
}

func createLinksRollupsMVFor(view, source, dest string) string {
	return `CREATE MATERIALIZED VIEW IF NOT EXISTS ` + view + ` TO ` + dest + ` AS
SELECT tenant_id,
  toStartOfHour(ts) AS bucket,
  target,
  ttl,
  from_ip,
  to_ip,
  count() AS link_count
FROM ` + source + `
GROUP BY tenant_id, bucket, target, ttl, from_ip, to_ip`
}

// chIdentRe validates a ClickHouse database identifier (names derive from
// UUIDs, never user input — validated, fail closed). Parity with flowstore.
var chIdentRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Target is where one tenant's path rows live (S-T2 siloed/hybrid isolation,
// TENANT-001). Zero value = the shared (pooled) store; Database routes to a
// per-tenant ClickHouse database; BaseURL pins a residency data plane.
type Target struct {
	BaseURL  string
	Database string
}

// TargetRouter resolves a tenant's path-store target using the operation
// context. FAIL CLOSED: a routing error fails the operation rather than landing
// a siloed tenant's rows in the pooled tables.
type TargetRouter func(ctx context.Context, tenantID string) (Target, error)

// qualify renders <database>.<table> for a routed target ("" db = pooled).
func qualify(t Target, table string) (string, error) {
	if t.Database == "" {
		return table, nil
	}
	if !chIdentRe.MatchString(t.Database) {
		return "", fmt.Errorf("pathstore: refusing malformed database name %q", t.Database)
	}
	return t.Database + "." + table, nil
}

// ClickHouse persists paths to a ClickHouse HTTP endpoint. TLS in transit is
// supported by using an https URL (docs/guardrails.md G7-12).
type ClickHouse struct {
	base   string
	conn   *chclient.Conn // shared transport (TLS client + breaker), CODE-006
	router TargetRouter   // nil = everything pooled (TENANT-001)
	// tenantScoping (TENANT-004): attach the per-request tenant custom setting
	// to tenant-scoped reads so the setting-scoped reader row policy can
	// constrain the query path at the DB. Off by default; defaulted on by the
	// multi-tenant/regulated profile.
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

// readerPolicyTables are the pooled tables the reader row policy covers.
func readerPolicyTables() []string {
	return []string{hopsTable, linksTable, hopsRollupsTable, linksRollupsTable}
}

// VerifyReaderIsolation is the boot proof that the reader lane is DB-enforced
// (chclient.VerifyReader). It runs after EnsureReaderRowPolicy.
func (c *ClickHouse) VerifyReaderIsolation(ctx context.Context, readerUser string) error {
	return chclient.VerifyReader(ctx, c.conn, c.base, c.reader, chclient.ReaderCheck{
		Plane: "pathstore", ReaderUser: readerUser, TenantSetting: tenantSettingName, Tables: readerPolicyTables(),
	})
}

// SiloReaderScope (DPR-323) is this store's reader scope for per-tenant
// databases; scoped reports whether its tenant reads are scoped at all. A
// scoped store's per-tenant reads run as the reader login, so the silo
// provisioner installs this scope on every per-tenant database it creates.
func (c *ClickHouse) SiloReaderScope() (scope chclient.SiloScope, scoped bool) {
	return chclient.SiloScope{
		Plane: "pathstore", Control: c.conn, ControlBase: c.base, Reader: c.reader,
		ReaderUser: c.readerUser, TenantSetting: tenantSettingName,
	}, c.tenantScoping
}

// WithRouter installs the silo/residency isolation router (TENANT-001; the
// main.go attach seam). nil keeps everything pooled.
func (c *ClickHouse) WithRouter(r TargetRouter) *ClickHouse { c.router = r; return c }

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

// EnsureTenantDatabase creates/migrates a tenant's isolated database + path
// tables on its data plane (idempotent — the silo provisioner calls it at
// provision and on catch-up). The tenant component key keeps the silo schema
// ledger separate from the pooled pathstore ledger.
// TENANT-001.
func (c *ClickHouse) EnsureTenantDatabase(ctx context.Context, t Target, retentionDays int) error {
	if t.Database == "" {
		return fmt.Errorf("pathstore: a tenant database name is required")
	}
	if !chIdentRe.MatchString(t.Database) {
		return fmt.Errorf("pathstore: refusing malformed database name %q", t.Database)
	}
	if err := c.execAt(ctx, t.BaseURL, "CREATE DATABASE IF NOT EXISTS "+t.Database, nil, nil); err != nil {
		return fmt.Errorf("pathstore: create tenant database: %w", err)
	}
	hopsV1, err := qualify(t, "probectl_path_hops")
	if err != nil {
		return err
	}
	linksV1, err := qualify(t, "probectl_path_links")
	if err != nil {
		return err
	}
	hops, err := qualify(t, hopsTable)
	if err != nil {
		return err
	}
	links, err := qualify(t, linksTable)
	if err != nil {
		return err
	}
	if _, err := chmigrate.Apply(ctx, chExec{c: c, base: t.BaseURL}, "pathstore:"+t.Database,
		chMigrationsFor(hopsV1, linksV1, hops, links), nil); err != nil {
		return fmt.Errorf("pathstore: migrate tenant database: %w", err)
	}
	if retentionDays > 0 {
		for _, table := range []string{hops, links} {
			ttl := fmt.Sprintf("ALTER TABLE %s MODIFY TTL toDateTime(ts) + INTERVAL %d DAY DELETE", table, retentionDays)
			if err := c.execAt(ctx, t.BaseURL, ttl, nil, nil); err != nil {
				return fmt.Errorf("pathstore: tenant retention TTL: %w", err)
			}
		}
	}
	return nil
}

// DropTenantDatabase removes a siloed tenant's database (offboard teardown).
func (c *ClickHouse) DropTenantDatabase(ctx context.Context, t Target) error {
	if t.Database == "" || !chIdentRe.MatchString(t.Database) {
		return fmt.Errorf("pathstore: refusing to drop malformed database name %q", t.Database)
	}
	return c.execAt(ctx, t.BaseURL, "DROP DATABASE IF EXISTS "+t.Database, nil, nil)
}

// tenantSettingName is the ClickHouse custom setting carrying the request
// tenant; the setting-scoped reader row policy binds SELECTs to getSetting()
// of it (parity with flowstore/otelstore/ebpfstore).
const tenantSettingName = "SQL_probectl_tenant"

// WithTenantScoping enables per-request custom-setting tenant scoping on reads
// (pair with EnsureReaderRowPolicy on the reader user).
// Tenant reads then run only on the reader lane (WithReader, DPR-285); without
// one they fail closed rather than run as the control login.
func (c *ClickHouse) WithTenantScoping(on bool) *ClickHouse { c.tenantScoping = on; return c }

// chMigrations is the pathstore's versioned ClickHouse schema (U-046),
// applied through internal/store/chmigrate with a server-side ledger.
// Shipped versions are immutable — schema changes are NEW versions with
// idempotent (IF NOT EXISTS / additive) statements.
func chMigrationsFor(hopsV1, linksV1, hopsV2, linksV2 string) []chmigrate.Migration {
	hopsRollup := strings.Replace(hopsV2, hopsTable, hopsRollupsTable, 1)
	linksRollup := strings.Replace(linksV2, linksTable, linksRollupsTable, 1)
	hopsRollupMV := strings.Replace(hopsV2, hopsTable, hopsRollupsMV, 1)
	linksRollupMV := strings.Replace(linksV2, linksTable, linksRollupsMV, 1)
	return []chmigrate.Migration{
		{Version: 1, Name: "create_path_tables", Statements: []string{createHopsV1For(hopsV1), createLinksV1For(linksV1)}},
		// v2 (Sprint 16, SCALE-006): (tenant_id, day) partitioning so the
		// retention TTL drops whole parts. PARTITION BY is immutable in
		// ClickHouse, so v2 creates NEW tables (_hops2/_links2) and discards the
		// v1 ones. Path snapshots are a RE-DISCOVERABLE cache (continuously
		// re-probed), so the discard loses no durable customer telemetry — the
		// reason this is allowed where a true telemetry store would not be.
		// SCHEMA-002: this exception is now GATE-ENFORCED via the typed
		// Destructive+Justification annotation below (CheckMigrations), not a
		// prose-only README note — and the gate fails if any OTHER store copies
		// this discard pattern without the same explicit, justified annotation.
		{Version: 2, Name: "path_tables_day_partitioned", Statements: []string{
			createHopsFor(hopsV2), createLinksFor(linksV2),
			"DROP TABLE IF EXISTS " + hopsV1,
			"DROP TABLE IF EXISTS " + linksV1,
		},
			Destructive:   true,
			Justification: "PARTITION BY is immutable in ClickHouse; path-discovery snapshots are a re-discoverable cache (continuously re-probed), not durable telemetry — the day-partition re-partition discards only cache that is rebuilt over time (SCHEMA-002)",
		},
		{Version: 3, Name: "hourly_path_rollups", Statements: []string{
			createHopsRollupsFor(hopsRollup),
			createLinksRollupsFor(linksRollup),
			createHopsRollupsMVFor(hopsRollupMV, hopsV2, hopsRollup),
			createLinksRollupsMVFor(linksRollupMV, linksV2, linksRollup),
		}},
		{Version: 4, Name: "path_measurement_fidelity", Statements: []string{
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS fidelity_version UInt8 DEFAULT 0",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS probe_transport LowCardinality(String) DEFAULT ''",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS acquisition_mode LowCardinality(String) DEFAULT ''",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS timing_source LowCardinality(String) DEFAULT ''",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS hop_visibility LowCardinality(String) DEFAULT ''",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS kernel_timestamping UInt8 DEFAULT 0",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS hardware_timestamping UInt8 DEFAULT 0",
		}},
		{Version: 5, Name: "path_discovery_counts", Statements: []string{
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS trace_count UInt32 DEFAULT 0",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS max_hops UInt32 DEFAULT 0",
		}},
		{Version: 6, Name: "path_verified_discovery_clock", Statements: []string{
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS discovery_clock_verified UInt8 DEFAULT 0",
		}},
		{Version: 7, Name: "path_discovery_completion_clock", Statements: []string{
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS discovery_started_at Nullable(DateTime64(9, 'UTC')) DEFAULT NULL",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS discovery_completed_at Nullable(DateTime64(9, 'UTC')) DEFAULT NULL",
		}},
		{Version: 8, Name: "path_quoted_ipv4_ttl", Statements: []string{
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS quoted_ttl UInt8 DEFAULT 0",
		}},
		{Version: 9, Name: "path_discovery_test", Statements: []string{
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS discovery_test_id String DEFAULT ''",
			"ALTER TABLE " + linksV2 + " ADD COLUMN IF NOT EXISTS discovery_test_id String DEFAULT ''",
		}},
		// -1 marks a responder stored before forwarding loss was computed, so
		// it reads back as unknown rather than as zero loss.
		{Version: 10, Name: "path_forwarding_loss", Statements: []string{
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS forwarding_loss_ratio Float64 DEFAULT -1",
		}},
		// What each router quoted of the probe (its TOS byte and source
		// address) and the round's probe DSCP and path-MTU result. -1 marks a
		// value the round did not carry (a hop without an agreeing quote, a
		// trace without a path-MTU probe, a round stored before these columns
		// existed), so it reads back as absent rather than as zero.
		{Version: 11, Name: "path_quotes_and_mtu", Statements: []string{
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS quoted_tos Int16 DEFAULT -1",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS quoted_source String DEFAULT ''",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS probe_dscp Int8 DEFAULT -1",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS mtu_bytes Int32 DEFAULT -1",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS mtu_reached UInt8 DEFAULT 0",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS mtu_link UInt16 DEFAULT 0",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS mtu_drop_ips Array(String) DEFAULT []",
			"ALTER TABLE " + hopsV2 + " ADD COLUMN IF NOT EXISTS mtu_drop_mtus Array(UInt16) DEFAULT []",
		}},
	}
}

func chMigrations() []chmigrate.Migration {
	return chMigrationsFor("probectl_path_hops", "probectl_path_links", hopsTable, linksTable)
}

// CHMigrations exposes the pathstore's ClickHouse migration list to the
// migration-gate (SCHEMA-001).
func CHMigrations() []chmigrate.Migration { return chMigrations() }

// v1 DDL stays VERBATIM (shipped versions are immutable — the ledger checksum
// refuses drift); v2 supersedes it.
func createHopsV1For(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String, path_id String, target String, target_ip String, mode String,
  ts DateTime64(3), ttl UInt8, responder String,
  sent UInt32, received UInt32, loss_ratio Float64,
  rtt_min_ms Float64, rtt_avg_ms Float64, rtt_max_ms Float64,
  mpls_labels Array(UInt32)
) ENGINE = MergeTree PARTITION BY tenant_id ORDER BY (tenant_id, target, ts, ttl, responder)`
}

func createLinksV1For(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String, path_id String, target String, ts DateTime64(3),
  ttl UInt8, from_ip String, to_ip String
) ENGINE = MergeTree PARTITION BY tenant_id ORDER BY (tenant_id, target, ts, ttl, from_ip, to_ip)`
}

// chExec adapts the store's HTTP client to the chmigrate runner.
type chExec struct {
	c    *ClickHouse
	base string
}

func (e chExec) Exec(ctx context.Context, sql string, p chmigrate.Params) error {
	return e.c.execAt(ctx, e.base, sql, chParams(p), nil)
}
func (e chExec) Query(ctx context.Context, sql string, p chmigrate.Params) ([]map[string]any, error) {
	return e.c.queryControl(ctx, e.base, sql, chParams(p))
}

// newClickHouse connects to a ClickHouse HTTP endpoint and ensures the schema
// via versioned, ledger-recorded migrations (U-046).
func newClickHouse(rawURL string) (*ClickHouse, error) { return NewClickHouseRetained(rawURL, 0) }

// NewClickHouseRetained is newClickHouse plus the boot-applied retention TTL
// (Sprint 16, SCALE-006 — the flowstore pattern: runtime config, not schema).
// retentionDays > 0 ALTERs a delete-TTL onto both path tables, idempotently.
func NewClickHouseRetained(rawURL string, retentionDays int) (*ClickHouse, error) {
	return NewClickHouseRetainedWithClient(rawURL, retentionDays, nil)
}

// NewClickHouseRetainedWithClient uses a caller-supplied hardened transport
// when credentials or private trust are required. A nil client retains the
// package's certificate-verifying default.
func NewClickHouseRetainedWithClient(rawURL string, retentionDays int, client *http.Client) (*ClickHouse, error) {
	c := &ClickHouse{base: strings.TrimRight(rawURL, "/"), conn: chclient.NewWithClient(client)}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := chmigrate.Apply(ctx, chExec{c: c}, "pathstore", chMigrations(), nil); err != nil {
		return nil, fmt.Errorf("pathstore: migrate: %w", err)
	}
	if retentionDays > 0 {
		for _, table := range []string{hopsTable, linksTable} {
			ttl := fmt.Sprintf("ALTER TABLE %s MODIFY TTL toDateTime(ts) + INTERVAL %d DAY DELETE", table, retentionDays)
			if err := c.exec(ctx, ttl, nil, nil); err != nil {
				return nil, fmt.Errorf("pathstore: apply retention TTL: %w", err)
			}
		}
	}
	return c, nil
}

type hopRow struct {
	TenantID               string   `json:"tenant_id"`
	PathID                 string   `json:"path_id"`
	Target                 string   `json:"target"`
	TargetIP               string   `json:"target_ip"`
	Mode                   string   `json:"mode"`
	TraceCount             int      `json:"trace_count"`
	MaxHops                int      `json:"max_hops"`
	FidelityVersion        int      `json:"fidelity_version"`
	ProbeTransport         string   `json:"probe_transport"`
	AcquisitionMode        string   `json:"acquisition_mode"`
	TimingSource           string   `json:"timing_source"`
	HopVisibility          string   `json:"hop_visibility"`
	KernelTimestamping     uint8    `json:"kernel_timestamping"`
	HardwareTimestamping   uint8    `json:"hardware_timestamping"`
	DiscoveryClockVerified uint8    `json:"discovery_clock_verified"`
	DiscoveryCompletedAt   *string  `json:"discovery_completed_at"`
	DiscoveryStartedAt     *string  `json:"discovery_started_at"`
	DiscoveryTestID        string   `json:"discovery_test_id,omitempty"`
	TS                     string   `json:"ts"`
	TTL                    int      `json:"ttl"`
	Responder              string   `json:"responder"`
	Sent                   int      `json:"sent"`
	Received               int      `json:"received"`
	LossRatio              float64  `json:"loss_ratio"`
	RTTMin                 float64  `json:"rtt_min_ms"`
	RTTAvg                 float64  `json:"rtt_avg_ms"`
	RTTMax                 float64  `json:"rtt_max_ms"`
	MPLS                   []uint32 `json:"mpls_labels"`
	QuotedTTL              uint8    `json:"quoted_ttl"`
	ForwardingLossRatio    float64  `json:"forwarding_loss_ratio"`
	QuotedTOS              int16    `json:"quoted_tos"`
	QuotedSource           string   `json:"quoted_source"`
	ProbeDSCP              int8     `json:"probe_dscp"`
	MTUBytes               int32    `json:"mtu_bytes"`
	MTUReached             uint8    `json:"mtu_reached"`
	MTULink                uint16   `json:"mtu_link"`
	MTUDropIPs             []string `json:"mtu_drop_ips"`
	MTUDropMTUs            []uint16 `json:"mtu_drop_mtus"`
}

type linkRow struct {
	TenantID        string `json:"tenant_id"`
	PathID          string `json:"path_id"`
	DiscoveryTestID string `json:"discovery_test_id,omitempty"`
	Target          string `json:"target"`
	TS              string `json:"ts"`
	TTL             int    `json:"ttl"`
	From            string `json:"from_ip"`
	To              string `json:"to_ip"`
}

// hopRows and linkRows are one discovery round as stored: the rows SaveBatch
// inserts, and the rows every backend's tenant export emits.
func hopRows(tenantID, pathID, testID, ts string, trustedDiscoveryTime bool, p *path.Path, completed ...time.Time) []hopRow {
	var completion *string
	var started *string
	if len(completed) > 1 && trustedDiscoveryTime && !completed[1].IsZero() {
		value := completed[1].UTC().Format("2006-01-02 15:04:05.000000000")
		started = &value
	}
	if len(completed) != 0 && trustedDiscoveryTime && !completed[0].IsZero() {
		value := completed[0].UTC().Format("2006-01-02 15:04:05.000000000")
		completion = &value
	}
	fidelity := path.MeasurementFidelity{}
	if p.MeasurementFidelity != nil {
		fidelity = *p.MeasurementFidelity
	}
	mtu := storableMTU(p.MTU)
	var rows []hopRow
	for _, h := range p.Hops {
		for _, n := range h.Nodes {
			labels := make([]uint32, 0, len(n.MPLS))
			for _, l := range n.MPLS {
				labels = append(labels, l.Label)
			}
			rows = append(rows, hopRow{
				TenantID: tenantID, PathID: pathID, Target: p.Target, TargetIP: p.TargetIP, Mode: p.Mode,
				TraceCount: p.TraceCount, MaxHops: p.MaxHops,
				FidelityVersion: fidelity.Version, ProbeTransport: fidelity.ProbeTransport,
				AcquisitionMode: fidelity.AcquisitionMode, TimingSource: fidelity.TimingSource,
				HopVisibility: fidelity.HopVisibility, KernelTimestamping: boolByte(fidelity.KernelTimestamping),
				HardwareTimestamping:   boolByte(fidelity.HardwareTimestamping),
				DiscoveryClockVerified: boolByte(trustedDiscoveryTime),
				DiscoveryCompletedAt:   completion,
				DiscoveryStartedAt:     started,
				DiscoveryTestID:        testID,
				TS:                     ts, TTL: h.TTL, Responder: n.IP, Sent: n.Sent, Received: n.Received, LossRatio: n.LossRatio,
				RTTMin: n.RTTMinMs, RTTAvg: n.RTTAvgMs, RTTMax: n.RTTMaxMs, MPLS: labels, QuotedTTL: n.QuotedTTL,
				ForwardingLossRatio: storableForwardingLoss(n.ForwardingLossRatio),
				QuotedTOS:           storableQuotedTOS(n.QuotedTOS), QuotedSource: n.QuotedSource,
				ProbeDSCP: storableProbeDSCP(p.ProbeDSCP), MTUBytes: mtu.bytes, MTUReached: mtu.reached,
				MTULink: mtu.link, MTUDropIPs: mtu.ips, MTUDropMTUs: mtu.mtus,
			})
		}
	}
	return rows
}

func linkRows(tenantID, pathID, testID, ts string, p *path.Path) []linkRow {
	rows := make([]linkRow, 0, len(p.Links))
	for _, l := range p.Links {
		rows = append(rows, linkRow{TenantID: tenantID, PathID: pathID, DiscoveryTestID: testID, Target: p.Target, TS: ts, TTL: l.TTL, From: l.From, To: l.To})
	}
	return rows
}

// EnsureReaderRowPolicy installs the SETTING-SCOPED row policy (TENANT-004
// parity): the readerUser's SELECTs on the path tables are constrained to rows
// whose tenant_id equals the per-request custom setting SQL_probectl_tenant.
// An UNSET setting matches NO rows — fail closed.
func (c *ClickHouse) EnsureReaderRowPolicy(ctx context.Context, readerUser string) error {
	if !chUserRe.MatchString(readerUser) {
		return fmt.Errorf("pathstore: refusing malformed ClickHouse user identifier %q", readerUser)
	}
	for _, table := range readerPolicyTables() {
		for _, ddl := range chclient.ReaderRowPolicyStatements("probectl_reader_scope", table, tenantSettingName, readerUser) {
			if err := c.exec(ctx, ddl, nil, nil); err != nil {
				return fmt.Errorf("pathstore: reader row policy: %w", err)
			}
		}
	}
	c.readerUser = readerUser
	return nil
}

// ensureRowPolicies installs DB-level tenancy on the path tables (U-026) —
// same model as flowstore: per-tenant CH users see only their rows;
// serviceUser keeps full access.
func (c *ClickHouse) ensureRowPolicies(ctx context.Context, serviceUser string) error {
	if serviceUser == "" {
		serviceUser = "default"
	}
	if !chUserRe.MatchString(serviceUser) {
		return fmt.Errorf("pathstore: refusing malformed ClickHouse user identifier %q", serviceUser)
	}
	for _, table := range []string{hopsTable, linksTable, hopsRollupsTable, linksRollupsTable} {
		for _, ddl := range []string{
			fmt.Sprintf("CREATE ROW POLICY IF NOT EXISTS probectl_tenant_isolation ON %s FOR SELECT USING tenant_id = currentUser() TO ALL EXCEPT %s", table, chclient.QuotePolicyUser(serviceUser)),
			fmt.Sprintf("CREATE ROW POLICY IF NOT EXISTS probectl_service_access ON %s FOR SELECT USING 1 TO %s", table, chclient.QuotePolicyUser(serviceUser)),
		} {
			if err := c.exec(ctx, ddl, nil, nil); err != nil {
				return fmt.Errorf("pathstore: row policy: %w", err)
			}
		}
	}
	return nil
}

func (c *ClickHouse) Save(ctx context.Context, tenantID string, p *path.Path) error {
	if tenantID == "" {
		return ErrNoTenant
	}
	observedAt, trusted := discoveryStartedAt(ctx)
	return c.SaveBatch(ctx, []PathItem{{
		TenantID: tenantID, roundID: discoveryRoundID(ctx), testID: discoveryTestID(ctx), P: p, ObservedAt: observedAt, TrustedDiscoveryTime: trusted,
		CompletedAt: discoveryCompletedAt(ctx),
	}})
}

// SaveBatch persists MANY discoveries in one insert per table (Sprint 14,
// SCALE-009 — the cross-path batching window): N paths cost 2 requests, not
// 2N. Used by BatchingSaver; Save is the single-item case.
func (c *ClickHouse) SaveBatch(ctx context.Context, items []PathItem) error {
	// TENANT-001: group rows by routed Target so a siloed tenant's hops/links
	// land in its own database/data-plane. Buffers are per target.
	type buf struct{ hops, links bytes.Buffer }
	bufs := map[Target]*buf{}
	var refused *PartialBatchError
	for _, it := range items {
		if it.TenantID == "" {
			return ErrNoTenant
		}
		t, err := c.route(ctx, it.TenantID)
		if err != nil {
			// D-62 (DPR-362): a tenant the router refuses (a quarantined
			// tenant) loses only its own paths; the co-batched tenants'
			// paths are still stored.
			refused = refused.add(it.TenantID, fmt.Errorf("pathstore: route tenant %s: %w", it.TenantID, err))
			continue
		}
		b := bufs[t]
		if b == nil {
			b = &buf{}
			bufs[t] = b
		}
		pathID, err := it.id()
		if err != nil {
			return err
		}
		observedAt := it.ObservedAt
		if observedAt.IsZero() {
			observedAt = time.Now().UTC() // direct, unbatched Save
		}
		ts := formatCHTime(observedAt)
		henc, lenc := json.NewEncoder(&b.hops), json.NewEncoder(&b.links)
		var completed time.Time
		if value := retainedCompletion(observedAt, it.TrustedDiscoveryTime, it.CompletedAt); value != nil {
			completed = *value
		}
		for _, row := range hopRows(it.TenantID, pathID, it.testID, ts, it.TrustedDiscoveryTime, it.P, completed, observedAt) {
			if err := henc.Encode(row); err != nil {
				return err
			}
		}
		for _, row := range linkRows(it.TenantID, pathID, it.testID, ts, it.P) {
			if err := lenc.Encode(row); err != nil {
				return err
			}
		}
	}
	for t, b := range bufs {
		hopsT, err := qualify(t, hopsTable)
		if err != nil {
			return err
		}
		linksT, err := qualify(t, linksTable)
		if err != nil {
			return err
		}
		if b.hops.Len() > 0 {
			if err := c.execAt(ctx, t.BaseURL, "INSERT INTO "+hopsT+" FORMAT JSONEachRow", nil, &b.hops); err != nil {
				return err
			}
		}
		if b.links.Len() > 0 {
			if err := c.execAt(ctx, t.BaseURL, "INSERT INTO "+linksT+" FORMAT JSONEachRow", nil, &b.links); err != nil {
				return err
			}
		}
	}
	if refused != nil {
		return refused
	}
	return nil
}

// PartialBatchError is a SaveBatch that stored every item it could route and
// refused the items of tenants whose routing failed — a quarantined tenant
// (D-62) or an unknown one. One tenant's refusal never drops another
// tenant's co-batched paths (DPR-362); the batcher counts only the refused
// items as lost.
type PartialBatchError struct {
	Refused  int
	ByTenant map[string]error
}

func (e *PartialBatchError) add(tenantID string, err error) *PartialBatchError {
	if e == nil {
		e = &PartialBatchError{ByTenant: map[string]error{}}
	}
	e.Refused++
	if _, seen := e.ByTenant[tenantID]; !seen {
		e.ByTenant[tenantID] = err
	}
	return e
}

func (e *PartialBatchError) Error() string {
	ids := make([]string, 0, len(e.ByTenant))
	for id := range e.ByTenant {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	first := e.ByTenant[ids[0]]
	return fmt.Sprintf("pathstore: %d path(s) of %d tenant(s) refused at routing (the rest were stored): %v", e.Refused, len(ids), first)
}

// Unwrap exposes each refused tenant's error (errors.Is matches
// tenancy.ErrTenantQuarantined through it).
func (e *PartialBatchError) Unwrap() []error {
	out := make([]error, 0, len(e.ByTenant))
	for _, err := range e.ByTenant {
		out = append(out, err)
	}
	return out
}

// Latest reconstructs the most recently saved path to target for a tenant from
// the hop + link rows.
// DeleteTenant removes every path row for the tenant from both tables
// (mutations_sync so the count-after is authoritative) and returns the
// pre-count and the verified remaining rows (U-027).
func (c *ClickHouse) DeleteTenant(ctx context.Context, tenantID string) (deleted, remaining int, err error) {
	if tenantID == "" {
		return 0, 0, ErrNoTenant
	}
	t, rerr := c.route(ctx, tenantID)
	if rerr != nil {
		return 0, -1, rerr
	}
	// TENANT-001: a siloed tenant's whole database is DROPPED (both tables go
	// together) — verified zero.
	if t.Database != "" {
		if derr := c.DropTenantDatabase(ctx, t); derr != nil {
			return 0, -1, derr
		}
		return 0, 0, nil
	}
	tp := chParams{"tenant": tenantID}
	// DPR-285: erasure stays on the control connection. The DELETE needs the
	// control login's ALTER privilege, and the before/after counts must see
	// every row the control login wrote, independent of the reader policy, so
	// a policy that hid rows could never produce a false verified-zero.
	for _, table := range []string{hopsTable, linksTable, hopsRollupsTable, linksRollupsTable} {
		out, qerr := c.queryControl(ctx, t.BaseURL, "SELECT count() AS n FROM "+table+" WHERE tenant_id={tenant:String}", tp)
		if qerr != nil {
			return deleted, -1, qerr
		}
		deleted += chCount(out)
		if eerr := c.execAt(ctx, t.BaseURL, "DELETE FROM "+table+" WHERE tenant_id={tenant:String} SETTINGS mutations_sync=2", tp, nil); eerr != nil {
			return deleted, -1, eerr
		}
		out, qerr = c.queryControl(ctx, t.BaseURL, "SELECT count() AS n FROM "+table+" WHERE tenant_id={tenant:String}", tp)
		if qerr != nil {
			return deleted, -1, qerr
		}
		remaining += chCount(out)
	}
	return deleted, remaining, nil
}

// PruneTenantBefore removes one tenant's raw hop and link rows older than
// cutoff, from its own database when it has one: the tenant's own retention
// clock, which may be tighter than the deployment's table TTL. The hourly
// rollups keep their own, longer clock. The counts run as the control login, so
// a reader policy can never hide rows from them.
func (c *ClickHouse) PruneTenantBefore(ctx context.Context, tenantID string, cutoff time.Time) (deleted int, err error) {
	if tenantID == "" {
		return 0, ErrNoTenant
	}
	if cutoff.IsZero() {
		return 0, nil
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	params := chParams{"tenant": tenantID, "cutoff": formatCHTime(cutoff)}
	const where = " WHERE tenant_id={tenant:String} AND ts < {cutoff:DateTime64(3)}"
	for _, name := range []string{hopsTable, linksTable} {
		table, err := qualify(t, name)
		if err != nil {
			return deleted, err
		}
		rows, err := c.queryControl(ctx, t.BaseURL, "SELECT count() AS n FROM "+table+where, params)
		if err != nil {
			return deleted, err
		}
		if err := c.execAt(ctx, t.BaseURL, "DELETE FROM "+table+where+" SETTINGS mutations_sync=2", params, nil); err != nil {
			return deleted, err
		}
		deleted += chCount(rows)
	}
	return deleted, nil
}

// ExportTenantHops and ExportTenantLinks stream every hop or link row of the
// tenant's discovery rounds as JSON Lines from its routed table: the path
// planes of the tenant portability bundle. The hourly rollups are aggregates
// of these rows and are not exported. The body is copied through, never
// buffered.
func (c *ClickHouse) ExportTenantHops(ctx context.Context, tenantID string, w io.Writer) (int64, error) {
	return c.exportTenant(ctx, tenantID, hopsTable, "ts, path_id, ttl, responder", w)
}

func (c *ClickHouse) ExportTenantLinks(ctx context.Context, tenantID string, w io.Writer) (int64, error) {
	return c.exportTenant(ctx, tenantID, linksTable, "ts, path_id, ttl, from_ip, to_ip", w)
}

func (c *ClickHouse) exportTenant(ctx context.Context, tenantID, table, orderBy string, w io.Writer) (int64, error) {
	if tenantID == "" {
		return 0, ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	qt, err := qualify(t, table)
	if err != nil {
		return 0, err
	}
	// DPR-285: a tenant export is a tenant read, so it rides the reader lane.
	lane, err := c.readLane(t, tenantID)
	if err != nil {
		return 0, err
	}
	sql := "SELECT * FROM " + qt + " WHERE tenant_id={tenant:String} ORDER BY " + orderBy + " FORMAT JSONEachRow"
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
		return 0, fmt.Errorf("pathstore: export: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("pathstore: export status %d: %s", resp.StatusCode, b)
	}
	return chclient.CopyRows(w, resp.Body)
}

func (c *ClickHouse) Latest(ctx context.Context, tenantID, target string) (*path.Path, bool, error) {
	if tenantID == "" {
		return nil, false, ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	hopsT, err := qualify(t, hopsTable)
	if err != nil {
		return nil, false, err
	}
	linksT, err := qualify(t, linksTable)
	if err != nil {
		return nil, false, err
	}
	// CORRECT-010: select the SINGLE newest snapshot (ORDER BY ts DESC LIMIT 1),
	// then read exactly that path_id's hops/links below. This newest-only read is
	// what makes a redelivered duplicate save harmless — it is never aggregated
	// across snapshots, so no dedup engine is needed (see doc.go). Do not widen
	// this to a cross-snapshot scan.
	meta, err := c.queryScoped(ctx, t, tenantID,
		"SELECT path_id, target_ip, mode, trace_count, max_hops, fidelity_version, probe_transport, acquisition_mode, timing_source, hop_visibility, kernel_timestamping, hardware_timestamping, probe_dscp, mtu_bytes, mtu_reached, mtu_link, mtu_drop_ips, mtu_drop_mtus FROM "+hopsT+" WHERE tenant_id={tenant:String} AND target={target:String} ORDER BY ts DESC LIMIT 1",
		chParams{"tenant": tenantID, "target": target})
	if err != nil {
		return nil, false, err
	}
	if len(meta) == 0 {
		return nil, false, nil
	}
	pathID := chToString(meta[0]["path_id"])
	p := &path.Path{
		Target: target, TargetIP: chToString(meta[0]["target_ip"]), Mode: chToString(meta[0]["mode"]),
		TraceCount: chToInt(meta[0]["trace_count"]), MaxHops: chToInt(meta[0]["max_hops"]),
		MeasurementFidelity: fidelityFromRow(meta[0]),
	}
	storedRoundExtras(p, meta[0])

	hopRows, err := c.queryScoped(ctx, t, tenantID,
		"SELECT ttl, responder, sent, received, loss_ratio, rtt_min_ms, rtt_avg_ms, rtt_max_ms, mpls_labels, quoted_ttl, forwarding_loss_ratio, quoted_tos, quoted_source FROM "+hopsT+" WHERE tenant_id={tenant:String} AND path_id={path:String} ORDER BY ttl, responder",
		chParams{"tenant": tenantID, "path": pathID})
	if err != nil {
		return nil, false, err
	}
	byTTL := map[int]*path.Hop{}
	var order []int
	maxTTL := 0
	for _, r := range hopRows {
		ttl := chToInt(r["ttl"])
		h := byTTL[ttl]
		if h == nil {
			h = &path.Hop{TTL: ttl}
			byTTL[ttl] = h
			order = append(order, ttl)
		}
		node := path.HopNode{
			IP: chToString(r["responder"]), Sent: chToInt(r["sent"]), Received: chToInt(r["received"]),
			LossRatio: chToFloat(r["loss_ratio"]), RTTMinMs: chToFloat(r["rtt_min_ms"]),
			RTTAvgMs: chToFloat(r["rtt_avg_ms"]), RTTMaxMs: chToFloat(r["rtt_max_ms"]),
		}
		for _, l := range chToUintSlice(r["mpls_labels"]) {
			node.MPLS = append(node.MPLS, path.MPLSLabel{Label: l})
		}
		node.QuotedTTL = storedQuotedTTL(r["quoted_ttl"])
		node.ForwardingLossRatio = storedForwardingLoss(r["forwarding_loss_ratio"])
		node.QuotedTOS, node.QuotedSource = storedQuotedTOS(r["quoted_tos"]), chToString(r["quoted_source"])
		if node.IP == p.TargetIP {
			p.DestinationReached = true
		}
		h.Nodes = append(h.Nodes, node)
		if ttl > maxTTL {
			maxTTL = ttl
		}
	}
	sort.Ints(order)
	for _, ttl := range order {
		p.Hops = append(p.Hops, *byTTL[ttl])
	}
	if p.MaxHops == 0 {
		p.MaxHops = maxTTL
	}

	linkRows, err := c.queryScoped(ctx, t, tenantID,
		"SELECT ttl, from_ip, to_ip FROM "+linksT+" WHERE tenant_id={tenant:String} AND path_id={path:String} ORDER BY ttl, from_ip, to_ip",
		chParams{"tenant": tenantID, "path": pathID})
	if err != nil {
		return nil, false, err
	}
	for _, r := range linkRows {
		p.Links = append(p.Links, path.Link{TTL: chToInt(r["ttl"]), From: chToString(r["from_ip"]), To: chToString(r["to_ip"])})
	}
	return p, true, nil
}

// History reconstructs a bounded, newest-first set of immutable discovery
// rounds. Every metadata, hop, and link query constrains tenant_id and target;
// an opaque path_id never acts as authorization by itself.
func (c *ClickHouse) History(ctx context.Context, tenantID, target string, q HistoryQuery) ([]Snapshot, error) {
	if tenantID == "" {
		return nil, ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	hopsT, err := qualify(t, hopsTable)
	if err != nil {
		return nil, err
	}
	linksT, err := qualify(t, linksTable)
	if err != nil {
		return nil, err
	}
	ctx, limit, remaining, err := admitHistory(ctx, q)
	if err != nil {
		return nil, err
	}
	params := chParams{
		"tenant": tenantID,
		"target": target,
		"limit":  strconv.Itoa(limit),
	}
	where := pathHistoryWhere(params, q.TestID)
	if len(q.IDs) > 0 {
		ids := q.IDs
		if len(ids) > limit {
			ids = ids[:limit]
		}
		predicates := make([]string, 0, len(ids))
		for i, id := range ids {
			key := "path" + strconv.Itoa(i)
			params[key] = id
			predicates = append(predicates, "path_id={"+key+":String}")
		}
		where += " AND (" + strings.Join(predicates, " OR ") + ")"
	} else {
		if !q.From.IsZero() {
			params["from"] = formatCHTime(q.From)
			where += " AND ts>={from:DateTime64(3)}"
		}
		if !q.To.IsZero() {
			params["to"] = formatCHTime(q.To)
			where += " AND ts<={to:DateTime64(3)}"
		}
	}
	if q.MaxBytes > 0 {
		// Keep the exact query boundaries against millisecond stored points.
		// Rounding either selector down can silently omit an included point.
		if !q.From.IsZero() {
			params["from"] = q.From.UTC().Format("2006-01-02 15:04:05.000000000")
		}
		if !q.To.IsZero() {
			params["to"] = q.To.UTC().Format("2006-01-02 15:04:05.000000000")
		}
		where = strings.ReplaceAll(where, "DateTime64(3)", "DateTime64(9,'UTC')")
		where = strings.ReplaceAll(where, "ts>=", "coalesce(discovery_started_at,ts)>=")
		where = strings.ReplaceAll(where, "ts<=", "coalesce(discovery_started_at,ts)<=")
		if len(q.IDs) == 0 && !q.From.IsZero() {
			params["from_index"] = formatCHTime(q.From.Truncate(time.Millisecond))
			where += " AND ts>={from_index:DateTime64(3)}"
		}
		if len(q.IDs) == 0 && !q.To.IsZero() {
			params["to_index"] = formatCHTime(q.To.Truncate(time.Millisecond).Add(time.Millisecond))
			where += " AND ts<{to_index:DateTime64(3)}"
		}
	}
	metaRows, err := c.queryScoped(ctx, t, tenantID,
		"SELECT path_id, any(p.discovery_test_id) AS source_test_id, any(target_ip) AS target_ip, any(mode) AS mode, any(trace_count) AS trace_count, any(max_hops) AS max_hops, any(fidelity_version) AS fidelity_version, any(probe_transport) AS probe_transport, any(acquisition_mode) AS acquisition_mode, any(timing_source) AS timing_source, any(hop_visibility) AS hop_visibility, any(kernel_timestamping) AS kernel_timestamping, any(hardware_timestamping) AS hardware_timestamping, any(probe_dscp) AS probe_dscp, any(mtu_bytes) AS mtu_bytes, any(mtu_reached) AS mtu_reached, any(mtu_link) AS mtu_link, any(mtu_drop_ips) AS mtu_drop_ips, any(mtu_drop_mtus) AS mtu_drop_mtus, min(discovery_clock_verified) AS discovery_clock_verified, coalesce(max(discovery_started_at),max(ts)) AS observed_at, any(p.discovery_completed_at) AS discovery_completed_at, toUInt8(countIf(isNull(p.discovery_completed_at))=0 AND uniqExact(p.discovery_completed_at)=1 AND countIf(isNull(discovery_started_at))=0 AND uniqExact(discovery_started_at)=1) AS completion_clock_complete FROM "+hopsT+" AS p"+
			" WHERE "+where+" GROUP BY path_id ORDER BY observed_at DESC, path_id DESC LIMIT {limit:UInt64}",
		params)
	if err != nil {
		return nil, err
	}
	if len(metaRows) == 0 {
		return []Snapshot{}, nil
	}
	if q.MaxBytes > 0 && len(metaRows) >= limit {
		return nil, ErrHistoryBudget
	}

	snapshots := make([]Snapshot, 0, len(metaRows))
	byID := make(map[string]*Snapshot, len(metaRows))
	for _, row := range metaRows {
		id := chToString(row["path_id"])
		if id == "" {
			if q.MaxBytes > 0 {
				return nil, fmt.Errorf("pathstore: complete history has an invalid round identity")
			}
			continue
		}
		if _, found := byID[id]; found && q.MaxBytes > 0 {
			return nil, fmt.Errorf("pathstore: complete history has a duplicate round identity")
		}
		snapshots = append(snapshots, Snapshot{
			ID:                   id,
			TestID:               chToString(row["source_test_id"]),
			ObservedAt:           parseCHTime(row["observed_at"]),
			TrustedDiscoveryTime: chToInt(row["discovery_clock_verified"]) == 1,
			Path: path.Path{
				Target: target, TargetIP: chToString(row["target_ip"]), Mode: chToString(row["mode"]),
				TraceCount: chToInt(row["trace_count"]), MaxHops: chToInt(row["max_hops"]),
				MeasurementFidelity: fidelityFromRow(row),
			},
		})
		storedRoundExtras(&snapshots[len(snapshots)-1].Path, row)
		if chToInt(row["completion_clock_complete"]) == 1 {
			completed := parseCHTime(row["discovery_completed_at"])
			snapshots[len(snapshots)-1].CompletedAt = retainedCompletion(snapshots[len(snapshots)-1].ObservedAt, snapshots[len(snapshots)-1].TrustedDiscoveryTime, completed)
		}
		byID[id] = &snapshots[len(snapshots)-1]
	}
	if len(snapshots) == 0 {
		return []Snapshot{}, nil
	}

	selectedParams := chParams{"tenant": tenantID, "target": target}
	predicates := make([]string, 0, len(snapshots))
	for i := range snapshots {
		key := "selected" + strconv.Itoa(i)
		selectedParams[key] = snapshots[i].ID
		predicates = append(predicates, "path_id={"+key+":String}")
	}
	selectedWhere := pathHistoryWhere(selectedParams, q.TestID) + " AND (" +
		strings.Join(predicates, " OR ") + ")"
	hopRows, err := c.queryScoped(ctx, t, tenantID,
		"SELECT path_id, ttl, responder, sent, received, loss_ratio, rtt_min_ms, rtt_avg_ms, rtt_max_ms, mpls_labels, quoted_ttl, forwarding_loss_ratio, quoted_tos, quoted_source FROM "+hopsT+
			" WHERE "+selectedWhere+" ORDER BY path_id, ttl, responder", selectedParams)
	if err != nil {
		return nil, err
	}
	hopsByPath := make(map[string]map[int]*path.Hop, len(snapshots))
	for _, row := range hopRows {
		id := chToString(row["path_id"])
		snapshot := byID[id]
		if snapshot == nil {
			if q.MaxBytes > 0 {
				return nil, fmt.Errorf("pathstore: complete history has an unselected hop round")
			}
			continue
		}
		byTTL := hopsByPath[id]
		if byTTL == nil {
			byTTL = map[int]*path.Hop{}
			hopsByPath[id] = byTTL
		}
		ttl := chToInt(row["ttl"])
		hop := byTTL[ttl]
		if hop == nil {
			hop = &path.Hop{TTL: ttl}
			byTTL[ttl] = hop
		}
		node := path.HopNode{
			IP: chToString(row["responder"]), Sent: chToInt(row["sent"]), Received: chToInt(row["received"]),
			LossRatio: chToFloat(row["loss_ratio"]), RTTMinMs: chToFloat(row["rtt_min_ms"]),
			RTTAvgMs: chToFloat(row["rtt_avg_ms"]), RTTMaxMs: chToFloat(row["rtt_max_ms"]),
		}
		for _, label := range chToUintSlice(row["mpls_labels"]) {
			node.MPLS = append(node.MPLS, path.MPLSLabel{Label: label})
		}
		node.QuotedTTL = storedQuotedTTL(row["quoted_ttl"])
		node.ForwardingLossRatio = storedForwardingLoss(row["forwarding_loss_ratio"])
		node.QuotedTOS, node.QuotedSource = storedQuotedTOS(row["quoted_tos"]), chToString(row["quoted_source"])
		if node.IP == snapshot.Path.TargetIP {
			snapshot.Path.DestinationReached = true
		}
		hop.Nodes = append(hop.Nodes, node)
		if ttl > snapshot.Path.MaxHops {
			snapshot.Path.MaxHops = ttl
		}
	}
	for i := range snapshots {
		byTTL := hopsByPath[snapshots[i].ID]
		order := make([]int, 0, len(byTTL))
		for ttl := range byTTL {
			order = append(order, ttl)
		}
		sort.Ints(order)
		for _, ttl := range order {
			hop := *byTTL[ttl]
			snapshots[i].Path.Hops = append(snapshots[i].Path.Hops, hop)
		}
	}

	linkRows, err := c.queryScoped(ctx, t, tenantID,
		"SELECT path_id, ttl, from_ip, to_ip FROM "+linksT+" WHERE "+selectedWhere+
			" ORDER BY path_id, ttl, from_ip, to_ip", selectedParams)
	if err != nil {
		return nil, err
	}
	for _, row := range linkRows {
		if snapshot := byID[chToString(row["path_id"])]; snapshot != nil {
			snapshot.Path.Links = append(snapshot.Path.Links, path.Link{
				TTL: chToInt(row["ttl"]), From: chToString(row["from_ip"]), To: chToString(row["to_ip"]),
			})
		} else if q.MaxBytes > 0 {
			return nil, fmt.Errorf("pathstore: complete history has an unselected link round")
		}
	}
	if q.MaxBytes > 0 {
		for _, snapshot := range snapshots {
			if err := chargeHistorySnapshot(ctx, &remaining, snapshot); err != nil {
				return nil, err
			}
		}
	}
	return snapshots, nil
}

func pathHistoryWhere(params chParams, testID string) string {
	const scope = "tenant_id={tenant:String} AND target={target:String}"
	if testID == "" {
		return scope
	}
	params["test"] = testID
	return scope + " AND discovery_test_id={test:String}"
}

func fidelityFromRow(row map[string]any) *path.MeasurementFidelity {
	version := chToInt(row["fidelity_version"])
	if version <= 0 {
		return nil
	}
	return &path.MeasurementFidelity{
		Version:              version,
		ProbeTransport:       chToString(row["probe_transport"]),
		AcquisitionMode:      chToString(row["acquisition_mode"]),
		TimingSource:         chToString(row["timing_source"]),
		HopVisibility:        chToString(row["hop_visibility"]),
		KernelTimestamping:   chToInt(row["kernel_timestamping"]) != 0,
		HardwareTimestamping: chToInt(row["hardware_timestamping"]) != 0,
	}
}

func boolByte(value bool) uint8 {
	if value {
		return 1
	}
	return 0
}

func formatCHTime(value time.Time) string {
	return value.UTC().Format("2006-01-02 15:04:05.000")
}

func parseCHTime(value any) time.Time {
	raw := chToString(value)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05.000", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

// Close is a no-op (the HTTP client needs no teardown).
func (c *ClickHouse) Close() error { return nil }

// chParams carries SERVER-BOUND query parameters (SEC-005/TENANT-108): each
// key k is sent as the HTTP parameter param_k and bound by ClickHouse to the
// {k:Type} placeholder in the SQL — values never enter the SQL text.
type chParams map[string]string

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

// queryScoped runs one tenant read (TENANT-004, DPR-285, DPR-323). With scoping
// on, every tenant read, pooled or of a routed per-tenant database, runs on
// the reader lane as the reader login, carrying the per-request tenant setting
// the reader row policy filters on (chclient.RouteRead, chclient.SiloScope).
func (c *ClickHouse) queryScoped(ctx context.Context, t Target, tenant, sql string, p chParams) ([]map[string]any, error) {
	lane, err := c.readLane(t, tenant)
	if err != nil {
		return nil, err
	}
	u := c.laneBase(lane, t.BaseURL) + "/?query=" + url.QueryEscape(sql+" FORMAT JSONEachRow") + p.qs()
	if c.tenantScoping && tenant != "" {
		u += "&" + tenantSettingName + "=" + url.QueryEscape(tenant)
	}
	return c.doQuery(ctx, lane.Conn, lane.Key, u)
}

// queryControl runs an operational read as the control login: erasure
// verification counts and schema probes, never a read whose rows are served
// to a tenant.
func (c *ClickHouse) queryControl(ctx context.Context, base, sql string, p chParams) ([]map[string]any, error) {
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
		return nil, fmt.Errorf("pathstore: clickhouse query: %w", err)
	}
	defer resp.Body.Close()
	// RED-003a/SCALE-001: bound the response read — a huge/malicious ClickHouse
	// body must not be buffered unbounded (all-tenant memory DoS). Fails closed
	// (ErrResponseTooLarge) on overflow instead of allocating the body.
	var body []byte
	if budget, ok := ctx.Value(historyWireBudgetKey{}).(*historyWireBudget); ok {
		if budget.remaining <= 0 {
			return nil, ErrHistoryBudget
		}
		body, err = chclient.ReadResponseBodyBounded(resp.Body, budget.remaining)
		budget.remaining -= int64(len(body))
	} else {
		body, err = chclient.ReadResponseBody(resp.Body)
	}
	if err != nil {
		return nil, fmt.Errorf("pathstore: clickhouse query: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("pathstore: clickhouse query status %d: %s", resp.StatusCode, body)
	}
	return chclient.Decode(body)
}

// BreakerStats exposes the storage breaker state (U-078 fallback metrics).
func (c *ClickHouse) BreakerStats() breaker.Stats { return c.conn.Stats() }

// chUserRe is the shape a ClickHouse USER identifier may take in our DDL
// (identifiers cannot be bound parameters; validated, fail closed).
var chUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$`)

// ClickHouse result coercions — shared via chclient (CODE-006).
func chCount(rows []map[string]any) int { return chclient.Count(rows) }
func chToString(v any) string           { return chclient.String(v) }
func chToFloat(v any) float64           { return chclient.Float(v) }
func chToInt(v any) int                 { return chclient.Int(v) }

func storedQuotedTTL(value any) uint8 {
	ttl := chToInt(value)
	if ttl < 1 || ttl > 255 {
		return 0
	}
	return uint8(ttl)
}
func chToUintSlice(v any) []uint32 { return chclient.UintSlice(v) }

// storableForwardingLoss writes an unknown forwarding loss as -1, the column's
// default for rounds stored before it existed.
func storableForwardingLoss(v *float64) float64 {
	if v == nil {
		return -1
	}
	return *v
}

// storableQuotedTOS writes a hop without an agreeing quote as -1, the
// column's default.
func storableQuotedTOS(v *uint8) int16 {
	if v == nil {
		return -1
	}
	return int16(*v)
}

// storedQuotedTOS reads the column back: negative (or absent) is no quote.
func storedQuotedTOS(value any) *uint8 {
	if value == nil {
		return nil
	}
	v := chToInt(value)
	if v < 0 || v > 255 {
		return nil
	}
	tos := uint8(v)
	return &tos
}

// storableProbeDSCP writes a round without a probe DSCP (a trace whose
// routers' quotes were not visible) as -1, the column's default.
func storableProbeDSCP(v *uint8) int8 {
	if v == nil {
		return -1
	}
	return int8(*v)
}

// mtuColumns is a path-MTU result as the hop rows store it.
type mtuColumns struct {
	bytes   int32
	reached uint8
	link    uint16
	ips     []string
	mtus    []uint16
}

// storableMTU flattens a path-MTU result into its columns. A trace without
// one stores bytes -1, the column's default.
func storableMTU(m *path.MTUResult) mtuColumns {
	out := mtuColumns{bytes: -1, ips: []string{}, mtus: []uint16{}}
	if m == nil {
		return out
	}
	out.bytes, out.reached, out.link = int32(m.Bytes), boolByte(m.Reached), uint16(m.LinkMTU)
	for _, d := range m.Drops {
		out.ips = append(out.ips, d.IP)
		out.mtus = append(out.mtus, uint16(d.MTU))
	}
	return out
}

// storedRoundExtras restores a round's probe DSCP and path-MTU result from
// one of its hop rows; negative (or absent) columns leave them absent.
func storedRoundExtras(p *path.Path, row map[string]any) {
	if v := row["probe_dscp"]; v != nil {
		if d := chToInt(v); d >= 0 && d <= 63 {
			dscp := uint8(d)
			p.ProbeDSCP = &dscp
		}
	}
	if row["mtu_bytes"] == nil || chToInt(row["mtu_bytes"]) < 0 {
		return
	}
	p.MTU = &path.MTUResult{Bytes: chToInt(row["mtu_bytes"]), Reached: chToInt(row["mtu_reached"]) != 0, LinkMTU: chToInt(row["mtu_link"])}
	ips, mtus := chToStringSlice(row["mtu_drop_ips"]), chToUintSlice(row["mtu_drop_mtus"])
	for i := 0; i < len(ips) && i < len(mtus); i++ {
		p.MTU.Drops = append(p.MTU.Drops, path.MTUDrop{IP: ips[i], MTU: int(mtus[i])})
	}
}

func chToStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		out = append(out, chToString(e))
	}
	return out
}

// storedForwardingLoss reads the column back: negative (or absent) is unknown.
func storedForwardingLoss(value any) *float64 {
	if value == nil {
		return nil
	}
	v := chToFloat(value)
	if v < 0 || v > 1 {
		return nil
	}
	return &v
}

// exec runs against the deployment-default endpoint (DDL/migrations/policies).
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
	resp, err := c.conn.Do(base, req)
	if err != nil {
		return fmt.Errorf("pathstore: clickhouse request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("pathstore: clickhouse status %d: %s", resp.StatusCode, b)
	}
	return nil
}

func randomID() (string, error) {
	b, err := crypto.Random(16)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
