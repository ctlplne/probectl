// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package flowstore persists normalized flow records (S38, F17) and serves the
// flow-analytics queries: top-talkers, per-exporter/interface capacity, and
// anomaly baselines. Two implementations share one contract: Memory (default,
// lightweight mode and tests) and ClickHouse (high-volume production), reached
// over the ClickHouse HTTP interface like pathstore — TLS in transit via an
// https URL (docs/guardrails.md G7-12).
//
// Tenancy: every row carries tenant_id; it leads the ClickHouse partition AND
// ORDER BY, and every query is tenant-scoped before anything else (docs/guardrails.md
// §6 — never a data path that can return cross-tenant rows).
package flowstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/anomaly"
	flowv1 "github.com/ctlplne/probectl/internal/gen/probectl/flow/v1"
)

// Row is one stored flow record (post-decode, post-enrichment).
type Row struct {
	TenantID  string `json:"tenant_id"`
	AgentID   string `json:"agent_id"`
	Exporter  string `json:"exporter"`
	ObsDomain uint32 `json:"obs_domain"`
	Protocol  string `json:"protocol"`

	// Private ingestion references, never a source/read grant. The digest is
	// taken before enrichment; the key binds it to the verified tenant and
	// exact source tuple. A zero set denotes legacy/unavailable metadata.
	RawFlowDigest            string `json:"raw_flow_digest,omitempty"`
	RoutingCaptureKey        string `json:"routing_capture_key,omitempty"`
	RoutingCapturedUnixNanos int64  `json:"routing_captured_unix_nanos,omitempty"`

	TS      time.Time `json:"-"` // analytics time axis (flow end)
	StartTS time.Time `json:"-"`
	// ClockBasis is private source provenance for exact timing reads.
	ClockBasis flowv1.FlowClockBasis `json:"-"`

	SrcAddr   string `json:"src_addr"`
	DstAddr   string `json:"dst_addr"`
	SrcPort   uint16 `json:"src_port"`
	DstPort   uint16 `json:"dst_port"`
	Transport string `json:"transport"`
	NetType   string `json:"net_type"`

	InIf     uint32 `json:"in_if"`
	OutIf    uint32 `json:"out_if"`
	VLAN     uint16 `json:"vlan"`
	ToS      uint8  `json:"tos"`
	TCPFlags uint8  `json:"tcp_flags"`
	NextHop  string `json:"next_hop"`

	Bytes         uint64 `json:"bytes"`
	Packets       uint64 `json:"packets"`
	Sampling      uint64 `json:"sampling"`
	BytesScaled   uint64 `json:"bytes_scaled"`
	PacketsScaled uint64 `json:"packets_scaled"`

	SrcASN     uint32 `json:"src_asn"`
	SrcASName  string `json:"src_as_name"`
	SrcCountry string `json:"src_country"`
	DstASN     uint32 `json:"dst_asn"`
	DstASName  string `json:"dst_as_name"`
	DstCountry string `json:"dst_country"`

	// Server-derived published-range attribution. Original packet identity and
	// traffic counters never depend on this metadata. Empty labels are unknown.
	SrcService          string `json:"src_service"`
	SrcServiceRegion    string `json:"src_service_region"`
	SrcServiceProvider  string `json:"src_service_provider"`
	SrcServiceStatus    string `json:"src_service_status"`
	DstService          string `json:"dst_service"`
	DstServiceRegion    string `json:"dst_service_region"`
	DstServiceProvider  string `json:"dst_service_provider"`
	DstServiceStatus    string `json:"dst_service_status"`
	ServiceClassifiedAt string `json:"service_classified_at,omitempty"`
	ServiceEvidence     string `json:"service_evidence,omitempty"`
}

// Top-talker groupings.
const (
	BySrc        = "src"
	ByDst        = "dst"
	ByPair       = "pair"
	BySrcASN     = "src_asn"
	ByDstASN     = "dst_asn"
	ByASName     = "as_name"
	BySrcCountry = "src_country"
	ByDstCountry = "dst_country"
	ByPort       = "port"
	ByProtocol   = "protocol"
	ByExporter   = "exporter"
	BySite       = "site"
)

// FilterField is an allowlisted, exact-match flow facet. Values are always
// transported as bound ClickHouse parameters; fields are the only query
// structure and are validated here before either backend sees them.
type FilterField string

const (
	FilterSrc         FilterField = "src"
	FilterDst         FilterField = "dst"
	FilterSrcASN      FilterField = "src_asn"
	FilterDstASN      FilterField = "dst_asn"
	FilterASName      FilterField = "as_name"
	FilterGroupASName FilterField = "group_as_name"
	FilterSrcCountry  FilterField = "src_country"
	FilterDstCountry  FilterField = "dst_country"
	FilterPort        FilterField = "port"
	FilterGroupPort   FilterField = "group_port"
	FilterProtocol    FilterField = "protocol"
	FilterExporter    FilterField = "exporter"
	FilterSite        FilterField = "site"
)

const (
	maxTopFilters  = 12
	maxFilterValue = 256
	maxSeriesKeys  = 6
)

// Filter narrows a flow query by one exact-match facet. Multiple filters are
// ANDed. Repeating a field is valid but usually yields no rows unless the
// normalized values are identical; clients should de-duplicate chips.
type Filter struct {
	Field FilterField `json:"field"`
	Value string      `json:"value"`
}

// TopQuery selects the top-N traffic contributors within a window.
type TopQuery struct {
	TenantID string
	By       string
	Window   time.Duration
	Bucket   time.Duration
	Limit    int
	Filters  []Filter
	// Sites says at which site each router stands (exporter address to site), as
	// the tenant's own list has it. A router in no site counts as its own.
	Sites map[string]string
	Now   time.Time // zero = time.Now()
}

// TopRow is one top-talkers result. Key is the group (address or ASN); Detail
// carries the pair's destination or the AS organization name. ExporterCount is
// the number of distinct tenant-local exporter identities that contributed to
// the aggregate. It describes observation multiplicity, not packet or
// conversation deduplication.
type TopRow struct {
	Key    string `json:"key"`
	Detail string `json:"detail,omitempty"`
	// Name and DetailName are what the tenant calls these addresses, where it has a name for
	// them. The store knows none; whoever answers a person adds them.
	Name          string `json:"name,omitempty"`
	DetailName    string `json:"detail_name,omitempty"`
	Bytes         uint64 `json:"bytes"`
	Packets       uint64 `json:"packets"`
	Flows         uint64 `json:"flows"`
	ExporterCount uint64 `json:"exporter_count"`
}

// SeriesPoint is one time bucket for one of the highest-ranked contributors.
// The series is deliberately capped independently of the tabular top-N result
// so a limit=1000 request cannot manufacture thousands of chart series.
type SeriesPoint struct {
	TS            time.Time `json:"ts"`
	Key           string    `json:"key"`
	Detail        string    `json:"detail,omitempty"`
	Bytes         uint64    `json:"bytes"`
	Packets       uint64    `json:"packets"`
	Flows         uint64    `json:"flows"`
	ExporterCount uint64    `json:"exporter_count"`
}

// MarshalJSON additionally emits the counters as STRINGS (bytes_str, ...)
// alongside the numbers (CORRECT-016): a flow byte total can exceed 2^53, where
// a JSON-number client (JavaScript's JSON.parse → float64) silently loses
// precision. The numeric fields stay for existing consumers; precision-sensitive
// clients read the string fields. Additive, so it never breaks the wire.
func (r TopRow) MarshalJSON() ([]byte, error) {
	type alias TopRow // avoid recursion
	return json.Marshal(struct {
		alias
		BytesStr   string `json:"bytes_str"`
		PacketsStr string `json:"packets_str"`
		FlowsStr   string `json:"flows_str"`
	}{
		alias:      alias(r),
		BytesStr:   strconv.FormatUint(r.Bytes, 10),
		PacketsStr: strconv.FormatUint(r.Packets, 10),
		FlowsStr:   strconv.FormatUint(r.Flows, 10),
	})
}

// CapacityQuery selects per-exporter/interface throughput over time buckets.
type CapacityQuery struct {
	TenantID  string
	Exporter  string // optional filter
	Direction string // in | out (which interface to group by); default in
	Window    time.Duration
	Bucket    time.Duration
	Now       time.Time
}

// CapacityPoint is one (exporter, interface, bucket) throughput sample,
// sampling-corrected.
type CapacityPoint struct {
	TS       time.Time `json:"ts"`
	Exporter string    `json:"exporter"`
	Iface    uint32    `json:"iface"`
	Bps      float64   `json:"bps"`
	Pps      float64   `json:"pps"`
}

// AnomalyQuery flags (exporter, interface) pairs whose latest bucket departs
// from their own baseline by more than Sensitivity standard deviations.
type AnomalyQuery struct {
	TenantID    string
	Exporter    string // optional filter
	Direction   string // in | out
	Window      time.Duration
	Bucket      time.Duration
	Sensitivity float64 // k in mean + k*stddev; default 3
	MinBps      float64 // ignore tiny links; default 1000
	Now         time.Time
}

// Anomaly is one flagged interface.
type Anomaly struct {
	Exporter    string    `json:"exporter"`
	Iface       uint32    `json:"iface"`
	TS          time.Time `json:"ts"`
	CurrentBps  float64   `json:"current_bps"`
	BaselineBps float64   `json:"baseline_bps"`
	StdDevBps   float64   `json:"stddev_bps"`
	Sigma       float64   `json:"sigma"`
	// Deviation is which way the current value departed from the baseline:
	// "up" for a surge, "down" for a collapse/outage (AI-10). Distinct from
	// AnomalyQuery.Direction, which selects ingress vs egress traffic.
	Deviation        string                 `json:"deviation,omitempty"`
	Model            string                 `json:"model,omitempty"`
	TrainingWindow   anomaly.TrainingWindow `json:"training_window,omitempty"`
	FeatureCitations []anomaly.Citation     `json:"feature_citations,omitempty"`
	Features         map[string]float64     `json:"features,omitempty"`
}

// Store is the flow persistence + analytics contract.
type Store interface {
	Insert(ctx context.Context, rows []Row) error
	TopTalkers(ctx context.Context, q TopQuery) ([]TopRow, error)
	TopSeries(ctx context.Context, q TopQuery, top []TopRow) ([]SeriesPoint, error)
	// MeasuredFrom is the start of what is known of a tenant's traffic from since on: since
	// itself when flows came before it, else the first flow, and the zero time without any.
	MeasuredFrom(ctx context.Context, tenantID string, since time.Time) (time.Time, error)
	Capacity(ctx context.Context, q CapacityQuery) ([]CapacityPoint, error)
	Anomalies(ctx context.Context, q AnomalyQuery) ([]Anomaly, error)
	// DeleteTenant removes EVERY flow of one tenant (S-T5 verifiable
	// deletion; routed: a siloed tenant's database is dropped) and returns
	// the remaining count for that tenant (0 = verified gone).
	DeleteTenant(ctx context.Context, tenantID string) (remaining int64, err error)
	// DeleteTenantBefore removes one tenant's flows older than cutoff
	// (S-T5 per-tenant retention).
	DeleteTenantBefore(ctx context.Context, tenantID string, cutoff time.Time) error
	// ExportTenant streams one tenant's flows as JSON Lines into w
	// (S-T5 portability export).
	ExportTenant(ctx context.Context, tenantID string, w io.Writer) (int64, error)
	Close() error
}

func validateInsertRows(rows []Row) error {
	for i := range rows {
		if rows[i].TenantID == "" {
			return ErrNoTenant
		}
		if err := validateRoutingCaptureRow(rows[i]); err != nil {
			return err
		}
	}
	return nil
}

// NewWithClient builds a Store with an optional hardened ClickHouse HTTP
// client. "memory" (or empty) is in-process; "clickhouse" persists to the
// ClickHouse HTTP endpoint at url. retentionDays > 0 adds a delete-TTL to the
// ClickHouse table (high-volume retention, S38).
func NewWithClient(mode, url string, retentionDays int, client *http.Client) (Store, error) {
	switch mode {
	case "", "memory":
		return NewMemory(), nil
	case "clickhouse":
		if url == "" {
			return nil, errors.New("flowstore: clickhouse mode requires PROBECTL_FLOWSTORE_URL")
		}
		return NewClickHouseWithClient(url, retentionDays, client)
	default:
		return nil, fmt.Errorf("flowstore: unknown mode %q (want memory|clickhouse)", mode)
	}
}

// --- query normalization (shared by both implementations) -------------------

// TopGroupings is every grouping a top-talkers query accepts, in the order an
// error lists them.
var TopGroupings = []string{BySrc, ByDst, ByPair, BySrcASN, ByDstASN, ByASName, BySrcCountry, ByDstCountry, ByPort, ByProtocol, ByExporter, BySite}

func (q *TopQuery) normalize() error {
	if q.TenantID == "" {
		return errors.New("flowstore: tenant required")
	}
	switch q.By {
	case "":
		q.By = BySrc
	case BySrc, ByDst, ByPair, BySrcASN, ByDstASN, ByASName,
		BySrcCountry, ByDstCountry, ByPort, ByProtocol, ByExporter, BySite:
	default:
		return fmt.Errorf("flowstore: unknown top-talkers grouping %q; use one of %s", q.By, strings.Join(TopGroupings, ", "))
	}
	if q.Window <= 0 {
		q.Window = time.Hour
	}
	if q.Limit <= 0 {
		q.Limit = 10
	}
	if q.Limit > 1001 {
		q.Limit = 1001
	}
	if q.Bucket <= 0 {
		q.Bucket = q.Window / 20
	}
	if q.Bucket < time.Minute {
		q.Bucket = time.Minute
	}
	if q.Bucket > q.Window {
		q.Bucket = q.Window
	}
	if len(q.Filters) > maxTopFilters {
		return fmt.Errorf("flowstore: too many filters (max %d)", maxTopFilters)
	}
	for i := range q.Filters {
		if err := q.Filters[i].normalize(); err != nil {
			return fmt.Errorf("flowstore: filter %d: %w", i+1, err)
		}
	}
	if q.Now.IsZero() {
		q.Now = time.Now()
	}
	return nil
}

// network is the range of addresses that a source or destination filter names, if it names one
// and not a single address.
func (f Filter) network() (netip.Prefix, bool) {
	if f.Field != FilterSrc && f.Field != FilterDst || !strings.Contains(f.Value, "/") {
		return netip.Prefix{}, false
	}
	network, err := netip.ParsePrefix(f.Value)
	return network, err == nil
}

func (f *Filter) normalize() error {
	f.Value = strings.TrimSpace(f.Value)
	if f.Value == "" {
		return errors.New("value is required")
	}
	if len(f.Value) > maxFilterValue {
		return fmt.Errorf("value exceeds %d bytes", maxFilterValue)
	}
	switch f.Field {
	case FilterSrc, FilterDst:
		if !strings.Contains(f.Value, "/") {
			return nil
		}
		network, err := netip.ParsePrefix(f.Value)
		if err != nil {
			return errors.New("a network is written like 192.0.2.0/24 or 2001:db8::/32")
		}
		f.Value = network.Masked().String()
		return nil
	case FilterASName, FilterGroupASName,
		FilterSrcCountry, FilterDstCountry,
		FilterProtocol, FilterExporter, FilterSite:
		return nil
	case FilterSrcASN, FilterDstASN:
		value, err := strconv.ParseUint(f.Value, 10, 32)
		if err != nil {
			return errors.New("ASN must be an unsigned 32-bit integer")
		}
		f.Value = strconv.FormatUint(value, 10)
		return nil
	case FilterPort:
		value, err := strconv.ParseUint(f.Value, 10, 16)
		if err != nil {
			return errors.New("port must be between 0 and 65535")
		}
		f.Value = strconv.FormatUint(value, 10)
		return nil
	case FilterGroupPort:
		value, err := strconv.ParseUint(f.Value, 10, 16)
		if err != nil || value == 0 {
			return errors.New("group_port must be between 1 and 65535")
		}
		f.Value = strconv.FormatUint(value, 10)
		return nil
	default:
		return fmt.Errorf("unknown field %q", f.Field)
	}
}

func seriesKeyLimit(top []TopRow) int {
	if len(top) < maxSeriesKeys {
		return len(top)
	}
	return maxSeriesKeys
}

func (q *CapacityQuery) normalize() error {
	if q.TenantID == "" {
		return errors.New("flowstore: tenant required")
	}
	switch q.Direction {
	case "":
		q.Direction = "in"
	case "in", "out":
	default:
		return fmt.Errorf("flowstore: unknown direction %q", q.Direction)
	}
	if q.Window <= 0 {
		q.Window = time.Hour
	}
	if q.Bucket <= 0 {
		q.Bucket = q.Window / 20
	}
	if q.Bucket < time.Minute {
		q.Bucket = time.Minute
	}
	if q.Now.IsZero() {
		q.Now = time.Now()
	}
	return nil
}

func (q *AnomalyQuery) normalize() error {
	c := CapacityQuery{TenantID: q.TenantID, Direction: q.Direction, Window: q.Window, Bucket: q.Bucket, Now: q.Now}
	if err := c.normalize(); err != nil {
		return err
	}
	q.Direction, q.Window, q.Bucket, q.Now = c.Direction, c.Window, c.Bucket, c.Now
	if q.Sensitivity <= 0 {
		q.Sensitivity = 3
	}
	if q.MinBps <= 0 {
		q.MinBps = 1000
	}
	return nil
}

func (q AnomalyQuery) capacityQuery() CapacityQuery {
	return CapacityQuery{TenantID: q.TenantID, Exporter: q.Exporter, Direction: q.Direction,
		Window: q.Window, Bucket: q.Bucket, Now: q.Now}
}
