// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpfstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/store/chclient"
	"github.com/ctlplne/probectl/internal/store/chmigrate"
)

const sharedEdgesTable = "probectl_ebpf_edges"

// edgesTable is the pooled table name; siloed tenants route to
// <database>.probectl_ebpf_edges via Target (TENANT-001).
const edgesTable = sharedEdgesTable

// tenantSettingName is the ClickHouse custom setting carrying the request
// tenant; the setting-scoped reader row policy binds SELECTs to getSetting()
// of it (TENANT-004 parity with flowstore/otelstore).
const tenantSettingName = "SQL_probectl_tenant"

// chIdentRe validates a ClickHouse database identifier (names derive from
// UUIDs, never user input — validated, fail closed). Parity with flowstore.
var chIdentRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Target is where one tenant's eBPF edges live (S-T2 siloed/hybrid isolation).
// The zero value is the shared (pooled) store; Database routes to a per-tenant
// ClickHouse database; BaseURL pins a residency data plane (TENANT-001).
type Target struct {
	BaseURL  string
	Database string
}

// TargetRouter resolves a tenant's eBPF-store target using the operation
// context. It must FAIL CLOSED: a routing error fails the operation rather than
// silently landing a siloed tenant's rows in the pooled table.
type TargetRouter func(ctx context.Context, tenantID string) (Target, error)

func tableFor(t Target) (string, error) {
	if t.Database == "" {
		return sharedEdgesTable, nil
	}
	if !chIdentRe.MatchString(t.Database) {
		return "", fmt.Errorf("ebpfstore: refusing malformed database name %q", t.Database)
	}
	return t.Database + "." + sharedEdgesTable, nil
}

// ClickHouse persists eBPF aggregates over the ClickHouse HTTP interface. The
// transport (TLS-hardened client, circuit breaker, JSONEachRow decode) is the
// shared chclient (CODE-006); this type owns only the eBPF schema + queries.
type ClickHouse struct {
	base   string
	conn   *chclient.Conn
	router TargetRouter // nil = everything pooled (TENANT-001)
	// tenantScoping (TENANT-004): attach the per-request tenant custom setting
	// to tenant-scoped reads so the reader row policy can constrain the query
	// path at the DB even if app-layer WHERE scoping is bypassed. Off by
	// default; defaulted on by the multi-tenant/regulated profile.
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

// VerifyReaderIsolation is the boot proof that the reader lane is DB-enforced
// (chclient.VerifyReader). It runs after EnsureReaderRowPolicy.
func (c *ClickHouse) VerifyReaderIsolation(ctx context.Context, readerUser string) error {
	return chclient.VerifyReader(ctx, c.conn, c.base, c.reader, chclient.ReaderCheck{
		Plane: "ebpfstore", ReaderUser: readerUser, TenantSetting: tenantSettingName, Tables: []string{edgesTable},
	})
}

// SiloReaderScope (DPR-323) is this store's reader scope for per-tenant
// databases; scoped reports whether its tenant reads are scoped at all. A
// scoped store's per-tenant reads run as the reader login, so the silo
// provisioner installs this scope on every per-tenant database it creates.
func (c *ClickHouse) SiloReaderScope() (scope chclient.SiloScope, scoped bool) {
	return chclient.SiloScope{
		Plane: "ebpfstore", Control: c.conn, ControlBase: c.base, Reader: c.reader,
		ReaderUser: c.readerUser, TenantSetting: tenantSettingName,
	}, c.tenantScoping
}

// readLane picks the connection for one tenant read (chclient.RouteRead).
func (c *ClickHouse) readLane(t Target, tenant string) (chclient.ReadLane, error) {
	return chclient.RouteRead(c.tenantScoping, tenant, t.Database != "", t.BaseURL, c.conn, c.reader)
}

func (c *ClickHouse) laneBase(lane chclient.ReadLane, routed string) string {
	if lane.Base != "" {
		return lane.Base
	}
	return c.baseFor(routed)
}

// WithTenantScoping enables per-request custom-setting tenant scoping on reads
// (pair with EnsureReaderRowPolicy on the reader user).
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

// EnsureTenantDatabase creates/migrates a tenant's isolated database + edges
// table on its data plane (idempotent — the silo provisioner calls it at
// provision and on catch-up). TENANT-001.
func (c *ClickHouse) EnsureTenantDatabase(ctx context.Context, t Target, retentionDays int) error {
	if t.Database == "" {
		return fmt.Errorf("ebpfstore: a tenant database name is required")
	}
	if !chIdentRe.MatchString(t.Database) {
		return fmt.Errorf("ebpfstore: refusing malformed database name %q", t.Database)
	}
	if err := c.execAt(ctx, t.BaseURL, "CREATE DATABASE IF NOT EXISTS "+t.Database, nil); err != nil {
		return fmt.Errorf("ebpfstore: create tenant database: %w", err)
	}
	table, err := tableFor(t)
	if err != nil {
		return err
	}
	if _, err := chmigrate.Apply(ctx, chExec{c: c, base: t.BaseURL}, "ebpfstore:"+t.Database, chMigrationsFor(table), nil); err != nil {
		return fmt.Errorf("ebpfstore: migrate tenant database: %w", err)
	}
	if retentionDays > 0 {
		ttl := fmt.Sprintf("ALTER TABLE %s MODIFY TTL toDateTime(window_start) + INTERVAL %d DAY DELETE", table, retentionDays)
		if err := c.execAt(ctx, t.BaseURL, ttl, nil); err != nil {
			return fmt.Errorf("ebpfstore: tenant retention TTL: %w", err)
		}
	}
	return nil
}

// DropTenantDatabase removes a siloed tenant's database (offboard teardown).
func (c *ClickHouse) DropTenantDatabase(ctx context.Context, t Target) error {
	if t.Database == "" || !chIdentRe.MatchString(t.Database) {
		return fmt.Errorf("ebpfstore: refusing to drop malformed database name %q", t.Database)
	}
	return c.execAt(ctx, t.BaseURL, "DROP DATABASE IF EXISTS "+t.Database, nil)
}

// edgesDDL is tenant-led (partition + ORDER BY) and a ReplacingMergeTree so a
// redelivered identical aggregate collapses (CORRECT-002 discipline). The day
// partition keeps the per-tenant delete-TTL cheap.
func edgesDDLFor(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (
  tenant_id String, agent_id String, window_start DateTime64(3),
  src_workload String, dst_workload String, dst_port UInt16,
  l7_protocol LowCardinality(String),
  bytes UInt64, packets UInt64, connections UInt64
) ENGINE = ReplacingMergeTree
PARTITION BY (tenant_id, toYYYYMMDD(window_start))
ORDER BY (tenant_id, window_start, src_workload, dst_workload, dst_port, l7_protocol)`
}

func chMigrationsFor(table string) []chmigrate.Migration {
	return []chmigrate.Migration{
		{Version: 1, Name: "create_ebpf_edges", Statements: []string{edgesDDLFor(table)}},
	}
}

func chMigrations() []chmigrate.Migration { return chMigrationsFor(sharedEdgesTable) }

// CHMigrations exposes the ebpfstore's ClickHouse migration list to the
// migration-gate (SCHEMA-001).
func CHMigrations() []chmigrate.Migration { return chMigrations() }

type chExec struct {
	c    *ClickHouse
	base string
}

func (e chExec) Exec(ctx context.Context, sql string, p chmigrate.Params) error {
	return e.c.execAt(ctx, e.base, sql, chParams(p))
}
func (e chExec) Query(ctx context.Context, sql string, p chmigrate.Params) ([]map[string]any, error) {
	return e.c.queryAt(ctx, e.base, sql+" FORMAT JSONEachRow", chParams(p))
}

func chParams(p chmigrate.Params) url.Values {
	if len(p) == 0 {
		return nil
	}
	v := url.Values{}
	for k, val := range p {
		v.Set("param_"+k, val)
	}
	return v
}

// NewClickHouseWithClient uses a caller-supplied hardened transport when the
// deployment authenticates ClickHouse without URL userinfo, then applies the
// versioned schema and optional delete-TTL.
func NewClickHouseWithClient(rawURL string, retentionDays int, client *http.Client) (*ClickHouse, error) {
	c := &ClickHouse{
		base: strings.TrimRight(rawURL, "/"),
		conn: chclient.NewWithClient(client),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := chmigrate.Apply(ctx, chExec{c: c}, "ebpfstore", chMigrations(), nil); err != nil {
		return nil, fmt.Errorf("ebpfstore: migrate: %w", err)
	}
	if retentionDays > 0 {
		ttl := fmt.Sprintf("ALTER TABLE %s MODIFY TTL toDateTime(window_start) + INTERVAL %d DAY DELETE", edgesTable, retentionDays)
		if err := c.exec(ctx, ttl, nil); err != nil {
			return nil, fmt.Errorf("ebpfstore: apply retention TTL: %w", err)
		}
	}
	return c, nil
}

type chEdge struct {
	Edge
	WindowStr string `json:"window_start"`
}

// Insert streams the batch as JSONEachRow, routed per tenant (TENANT-001):
// siloed tenants' edges land in their own database/data-plane, pooled tenants
// in the shared table. A routing failure fails the batch (fail closed).
func (c *ClickHouse) Insert(ctx context.Context, edges []Edge) error {
	if len(edges) == 0 {
		return nil
	}
	groups := map[Target][]Edge{}
	for i := range edges {
		if edges[i].TenantID == "" {
			continue // unscoped rows are dropped fail-closed
		}
		t, err := c.route(ctx, edges[i].TenantID)
		if err != nil {
			return fmt.Errorf("ebpfstore: route tenant %s: %w", edges[i].TenantID, err)
		}
		groups[t] = append(groups[t], edges[i])
	}
	for t, group := range groups {
		table, err := tableFor(t)
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, e := range group {
			if err := enc.Encode(chEdge{Edge: e, WindowStr: e.WindowStart.UTC().Format("2006-01-02 15:04:05.000")}); err != nil {
				return fmt.Errorf("ebpfstore: encode: %w", err)
			}
		}
		// SCALE-006: async_insert coalesces the many small eBPF batches server-side
		// instead of minting a part each; wait_for_async_insert keeps it durable.
		if err := c.execAt(ctx, t.BaseURL, "INSERT INTO "+table+" SETTINGS async_insert=1, wait_for_async_insert=1 FORMAT JSONEachRow", nil, &buf); err != nil {
			return err
		}
	}
	return nil
}

// TopEdges returns the tenant's heaviest edges in the window (bytes-desc),
// server-bound tenant parameter (never string-concatenated).
func (c *ClickHouse) TopEdges(ctx context.Context, tenantID string, q EdgeQuery) ([]Edge, error) {
	if tenantID == "" {
		return nil, ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	table, err := tableFor(t)
	if err != nil {
		return nil, err
	}
	where := "tenant_id={tenant:String}"
	params := url.Values{"param_tenant": {tenantID}}
	if !q.Since.IsZero() {
		where += " AND window_start>={since:DateTime64(3)}"
		params.Set("param_since", q.Since.UTC().Format("2006-01-02 15:04:05.000"))
	}
	if !q.Until.IsZero() {
		where += " AND window_start<={until:DateTime64(3)}"
		params.Set("param_until", q.Until.UTC().Format("2006-01-02 15:04:05.000"))
	}
	// RTP-16: the source-workload filter was accepted by the API and honored by
	// the memory backend but silently dropped here, so a scoped ClickHouse
	// service-map query returned every source. Apply it server-bound (exact
	// match, matching the memory backend).
	if q.SrcLike != "" {
		where += " AND src_workload={src:String}"
		params.Set("param_src", q.SrcLike)
	}
	if c.tenantScoping {
		params.Set(tenantSettingName, tenantID) // TENANT-004: DB-level scope
	}
	// RTP-16: alias the projected timestamp as window_start_text, NOT
	// window_start. ClickHouse resolves a WHERE-clause identifier against a
	// SELECT alias of the same name, so `toString(window_start) AS window_start`
	// made `window_start >= {since:DateTime64(3)}` compare a String to a
	// DateTime64 and fail with a 500. The scan loop does not read the projected
	// timestamp, so the alias name is free to change.
	sql := fmt.Sprintf("SELECT tenant_id, agent_id, toString(window_start) AS window_start_text, src_workload, dst_workload, dst_port, l7_protocol, sum(bytes) AS bytes, sum(packets) AS packets, sum(connections) AS connections FROM %s FINAL WHERE %s GROUP BY tenant_id, agent_id, window_start, src_workload, dst_workload, dst_port, l7_protocol ORDER BY bytes DESC LIMIT %d FORMAT JSONEachRow",
		table, where, clampLimit(q.Limit))
	// DPR-285: the tenant read rides the reader lane.
	lane, err := c.readLane(t, tenantID)
	if err != nil {
		return nil, err
	}
	rows, err := c.queryOn(ctx, lane.Conn, lane.Key, c.laneBase(lane, t.BaseURL), sql, params)
	if err != nil {
		return nil, err
	}
	out := make([]Edge, 0, len(rows))
	for _, r := range rows {
		out = append(out, Edge{
			TenantID: str(r["tenant_id"]), AgentID: str(r["agent_id"]),
			SrcWorkload: str(r["src_workload"]), DstWorkload: str(r["dst_workload"]),
			DstPort: uint16(num(r["dst_port"])), L7Protocol: str(r["l7_protocol"]),
			Bytes: uint64(num(r["bytes"])), Packets: uint64(num(r["packets"])),
			Connections: uint64(num(r["connections"])),
		})
	}
	return out, nil
}

// DeleteTenant erases a tenant's aggregates and verifies they are gone. A
// siloed tenant's whole database is DROPPED (TENANT-001); a pooled tenant gets
// a row delete + count-verify.
func (c *ClickHouse) DeleteTenant(ctx context.Context, tenantID string) (int64, error) {
	if tenantID == "" {
		return 0, ErrNoTenant
	}
	t, err := c.route(ctx, tenantID)
	if err != nil {
		return -1, err
	}
	if t.Database != "" { // siloed/hybrid: drop the per-tenant database whole
		if err := c.DropTenantDatabase(ctx, t); err != nil {
			return -1, err
		}
		return 0, nil
	}
	// mutations_sync=2: the mutation returns only once the rows are gone, so
	// the count below verifies the deletion instead of racing it. DPR-285: the
	// verification count runs as the control login (queryAt), so it sees every
	// row the control login wrote, independent of the reader policy.
	del := fmt.Sprintf("ALTER TABLE %s DELETE WHERE tenant_id={tenant:String} SETTINGS mutations_sync=2", sharedEdgesTable)
	if err := c.execAt(ctx, t.BaseURL, del, url.Values{"param_tenant": {tenantID}}); err != nil {
		return 0, err
	}
	rows, err := c.queryAt(ctx, t.BaseURL,
		fmt.Sprintf("SELECT count() AS n FROM %s WHERE tenant_id={tenant:String} FORMAT JSONEachRow", sharedEdgesTable),
		url.Values{"param_tenant": {tenantID}})
	if err != nil || len(rows) == 0 {
		return -1, err
	}
	return int64(num(rows[0]["n"])), nil
}

// PruneTenantBefore removes one tenant's aggregates older than cutoff, from its
// own database when it has one: the tenant's own retention clock, which may be
// tighter than the deployment's table TTL. The count runs as the control login,
// so a reader policy can never hide rows from it.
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
	table, err := tableFor(t)
	if err != nil {
		return 0, err
	}
	params := url.Values{"param_tenant": {tenantID}, "param_cutoff": {cutoff.UTC().Format("2006-01-02 15:04:05.000")}}
	const where = " WHERE tenant_id={tenant:String} AND window_start < {cutoff:DateTime64(3)}"
	rows, err := c.queryAt(ctx, t.BaseURL, "SELECT count() AS n FROM "+table+where+" FORMAT JSONEachRow", params)
	if err != nil {
		return 0, err
	}
	if err := c.execAt(ctx, t.BaseURL, "ALTER TABLE "+table+" DELETE"+where+" SETTINGS mutations_sync=2", params); err != nil {
		return 0, err
	}
	return chclient.Count(rows), nil
}

// ExportTenant streams every aggregate the tenant owns as JSON Lines from its
// routed table (the eBPF plane of the tenant portability bundle). FINAL
// collapses redelivered windows, so the bundle holds what the tenant's own
// reads return; the body is copied through, never buffered.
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
	sql := "SELECT * FROM " + table + " FINAL WHERE tenant_id={tenant:String} ORDER BY window_start, src_workload, dst_workload, dst_port FORMAT JSONEachRow"
	params := url.Values{"param_tenant": {tenantID}}
	if c.tenantScoping {
		params.Set(tenantSettingName, tenantID) // TENANT-004: DB-level scope
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.laneBase(lane, t.BaseURL)+"/?query="+url.QueryEscape(sql)+"&"+params.Encode(), nil)
	if err != nil {
		return 0, err
	}
	resp, err := lane.Conn.Do(lane.Key, req)
	if err != nil {
		return 0, fmt.Errorf("ebpfstore: export: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("ebpfstore: export status %d: %s", resp.StatusCode, b)
	}
	return chclient.CopyRows(w, resp.Body)
}

func (c *ClickHouse) Close() error { return nil }

// chUserRe validates a ClickHouse USER identifier in our DDL (identifiers
// cannot be bound parameters; validated, fail closed). Parity with flowstore.
var chUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$`)

func chValidUser(u string) error {
	if !chUserRe.MatchString(u) {
		return fmt.Errorf("refusing malformed ClickHouse user identifier %q", u)
	}
	return nil
}

// EnsureReaderRowPolicy installs the SETTING-SCOPED row policy (TENANT-004
// parity): the readerUser's SELECTs on the edges table are constrained to rows
// whose tenant_id equals the per-request custom setting SQL_probectl_tenant.
// An UNSET setting matches NO rows — fail closed.
func (c *ClickHouse) EnsureReaderRowPolicy(ctx context.Context, readerUser string) error {
	if err := chValidUser(readerUser); err != nil {
		return fmt.Errorf("ebpfstore: reader user: %w", err)
	}
	for _, ddl := range chclient.ReaderRowPolicyStatements("probectl_reader_scope", edgesTable, tenantSettingName, readerUser) {
		if err := c.exec(ctx, ddl, nil); err != nil {
			return fmt.Errorf("ebpfstore: reader row policy: %w", err)
		}
	}
	c.readerUser = readerUser
	return nil
}

// --- HTTP helpers over the shared chclient (CODE-006) ---

func (c *ClickHouse) exec(ctx context.Context, query string, body io.Reader) error {
	return c.execAt(ctx, "", query, nil, body)
}

// execAt runs against a routed data-plane endpoint ("" = the deployment
// default), so siloed tenants on a residency plane hit the right server
// (TENANT-001).
func (c *ClickHouse) execAt(ctx context.Context, base, query string, params url.Values, body ...io.Reader) error {
	u := c.baseFor(base) + "/?query=" + url.QueryEscape(query)
	if len(params) > 0 {
		u += "&" + params.Encode()
	}
	var rdr io.Reader
	if len(body) > 0 {
		rdr = body[0]
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, rdr)
	if err != nil {
		return err
	}
	resp, err := c.conn.Do(base, req)
	if err != nil {
		return fmt.Errorf("ebpfstore: request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("ebpfstore: status %d: %s", resp.StatusCode, b)
	}
	return nil
}

// queryAt runs an operational read as the control login (migration ledger,
// erasure verification) — never a read whose rows are served to a tenant.
func (c *ClickHouse) queryAt(ctx context.Context, base, sql string, params url.Values) ([]map[string]any, error) {
	return c.queryOn(ctx, c.conn, base, c.baseFor(base), sql, params)
}

func (c *ClickHouse) queryOn(ctx context.Context, conn *chclient.Conn, key, endpoint, sql string, params url.Values) ([]map[string]any, error) {
	u := endpoint + "/?query=" + url.QueryEscape(sql)
	if len(params) > 0 {
		u += "&" + params.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := conn.Do(key, req)
	if err != nil {
		return nil, fmt.Errorf("ebpfstore: query: %w", err)
	}
	defer resp.Body.Close()
	// RED-003a/SCALE-001: bound the response read — an unbounded io.ReadAll on a
	// huge/malicious ClickHouse body is an all-tenant memory DoS. Fails closed
	// (ErrResponseTooLarge) on overflow rather than allocating the whole body.
	raw, err := chclient.ReadResponseBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("ebpfstore: query: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("ebpfstore: query status %d: %s", resp.StatusCode, raw)
	}
	return chclient.Decode(raw)
}

func str(v any) string  { return chclient.String(v) }
func num(v any) float64 { return chclient.Float(v) }
