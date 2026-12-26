// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Flow analytics (S38, F17): tenant-scoped reads over the flow store. The
// tenant comes from the authenticated principal — never from a query param —
// and the store scopes every query by it before anything else (CONTRIBUTING.md).

type flowQualityRetention struct {
	MaxPerTenant  int `json:"max_per_tenant"`
	RetentionDays int `json:"retention_days"`
}

type flowQualityResponse struct {
	ContractVersion   string                `json:"contract_version"`
	Items             []flow.QualityReceipt `json:"items"`
	IngestRunning     bool                  `json:"ingest_running"`
	EffectiveLimit    int                   `json:"effective_limit"`
	Truncated         bool                  `json:"truncated"`
	AsOf              time.Time             `json:"as_of"`
	StaleAfterSeconds int                   `json:"stale_after_seconds"`
	Retention         flowQualityRetention  `json:"retention"`
}

// handleFlowIngestQuality serves one bounded current receipt per
// ACL-accepted exporter/protocol. It never exposes raw datagrams, decoded flow
// fields, rejected-source addresses, credentials, or free-form errors.
func (s *Server) handleFlowIngestQuality(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	limit, err := intParam(r, "limit", 100)
	if err != nil {
		return err
	}
	if limit > flow.MaxQualityReceiptRead {
		limit = flow.MaxQualityReceiptRead
	}
	state := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	if state != "" && !flow.ValidQualityState(state) {
		return apierror.BadRequest("state must be healthy, degraded, or stale")
	}
	protocol := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("protocol")))
	if protocol != "" && !flow.ValidQualityProtocol(protocol) {
		return apierror.BadRequest("protocol must be netflow, netflow5, netflow9, ipfix, or sflow5")
	}
	exporter := strings.TrimSpace(r.URL.Query().Get("exporter"))
	if exporter != "" {
		exporter, err = flow.NormalizeQualityExporter(exporter)
		if err != nil {
			return apierror.BadRequest(err.Error())
		}
	}
	agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	if len(agentID) > 128 {
		return apierror.BadRequest("agent_id must be at most 128 characters")
	}
	asOf := time.Now().UTC()
	resp := flowQualityResponse{
		ContractVersion: flow.QualityContractVersion,
		Items:           []flow.QualityReceipt{}, IngestRunning: s.flowQuality != nil,
		EffectiveLimit: limit, AsOf: asOf,
		StaleAfterSeconds: int(flow.QualityStaleAfter / time.Second),
		Retention: flowQualityRetention{
			MaxPerTenant:  flow.MaxQualityReceiptsPerTenant,
			RetentionDays: int(flow.QualityReceiptRetention / (24 * time.Hour)),
		},
	}
	if s.flowQuality == nil {
		writeJSON(w, http.StatusOK, resp)
		return nil
	}
	rows, truncated, err := s.flowQuality.ListQualityReceipts(r.Context(), tid, flow.QualityFilter{
		AgentID:  agentID,
		Exporter: exporter, Protocol: protocol, State: state, Limit: limit,
		AsOf: asOf,
	})
	if err != nil {
		return err
	}
	for i := range rows {
		rows[i] = flow.EvaluateQualityState(rows[i], asOf)
	}
	resp.Items, resp.Truncated = rows, truncated
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// flowIngestRunning reports whether this deployment has the flow plane's own
// ingest ledger wired.
//
// DPR-152: /v1/flows/top, /capacity and /anomalies each returned a bare items
// array, so an empty one meant BOTH "this tenant sends no flow" and "nothing in
// this deployment is receiving flow" — and the UI's own honest-state classifier
// (web/src/data/classifySurfaceTruth.ts) needs producerRunning to tell a
// blocked producer from a real zero. Every other flow read already says this;
// these three did not. The ledger is the same one /v1/flows/ingest-quality
// reports, so the field keeps one meaning across the plane.
func (s *Server) flowIngestRunning() bool { return s.flowQuality != nil }

// handleFlowTop serves GET /v1/flows/top — the top-talkers view.
// Query: by=<allowlisted facet>, window=1h, bucket=3m, limit=10, and repeated
// filter=<field>:<value>. Filters never carry tenant scope.
func (s *Server) handleFlowTop(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	window, err := windowParam(r, "window", time.Hour)
	if err != nil {
		return err
	}
	limit, err := intParam(r, "limit", 10)
	if err != nil {
		return err
	}
	bucket, err := windowParam(r, "bucket", 3*time.Minute)
	if err != nil {
		return err
	}
	filters, err := flowFiltersParam(r)
	if err != nil {
		return err
	}
	q := flowstore.TopQuery{
		TenantID: tid,
		By:       r.URL.Query().Get("by"),
		Window:   window,
		Bucket:   bucket,
		Limit:    limit,
		Filters:  filters,
	}
	// CORRECT-016: echo the public <=1000 limit.
	effLimit := limit
	if effLimit <= 0 {
		effLimit = 10
	}
	if effLimit > 1000 {
		effLimit = 1000
	}
	q.Limit = effLimit
	rows, series, truncated, err := s.topTraffic(r.Context(), q)
	if err != nil {
		return err
	}
	measured, err := s.measuredTraffic(r.Context(), tid, window)
	if err != nil {
		return err
	}
	s.nameAddresses(r.Context(), tid, q.By, rows)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":            rows,
		"ingest_running":   s.flowIngestRunning(),
		"series":           series,
		"effective_limit":  effLimit,
		"truncated":        truncated,
		"series_limit":     min(len(rows), 6),
		"window":           window.String(),
		"measured_seconds": int64(measured.Seconds()),
		"bucket":           bucket.String(),
		"filters":          filters,
	})
	return nil
}

// ownNamesBudget is how long a ranking waits for the names of the company's name server.
const ownNamesBudget = 700 * time.Millisecond

// WithOwnNames lets traffic show what the company's own name server calls a computer. Only private addresses are asked
// for: a public one would tell an outside name server whom somebody talks to.
func (s *Server) WithOwnNames(on bool) *Server {
	if on {
		s.privateNames = newReverseNames(net.DefaultResolver)
	}
	return s
}

// nameAddresses adds to addresses what the tenant itself calls them: its agents, its routers and
// its devices, as far as the reader may see the pages that these names come from, and the names of the
// company's name server for the rest.
func (s *Server) nameAddresses(ctx context.Context, tenant, by string, rows []flowstore.TopRow) {
	p := auth.PrincipalFrom(ctx)
	if len(rows) == 0 || p == nil || (by != flowstore.BySrc && by != flowstore.ByDst && by != flowstore.ByPair) {
		return
	}
	names, err := s.ownNames(ctx, tenant, func(permission string) bool { return s.permitted(ctx, p, permission) })
	if err != nil {
		s.log.Warn("the names of the tenant's own computers could not be read", "tenant_id", tenant, "error", err.Error())
		return
	}
	// The name server is that of whoever runs this server. The first organization on it is theirs. The same private address is
	// another computer to every other one, and what the operator calls theirs is none of its business.
	if s.privateNames != nil && tenant == tenancy.DefaultTenantID.String() {
		var unnamed []string
		for _, row := range rows {
			for _, text := range []string{row.Key, row.Detail} {
				address := plainAddress(text)
				if addr, err := netip.ParseAddr(address); err == nil && addr.IsPrivate() && names[address] == "" && !slices.Contains(unnamed, address) {
					unnamed = append(unnamed, address)
				}
			}
		}
		ctx, cancel := context.WithTimeout(ctx, ownNamesBudget)
		defer cancel()
		for address, name := range s.privateNames.lookupAll(ctx, unnamed) {
			names[address] = name
		}
	}
	for i := range rows {
		rows[i].Name = names[plainAddress(rows[i].Key)]
		if by == flowstore.ByPair {
			rows[i].DetailName = names[plainAddress(rows[i].Detail)]
		}
	}
}

// measuredTraffic is how much of a window that ends now the tenant's flows cover. A tenant whose
// first router began to send ten minutes ago has ten minutes of the last day, and a rate over the
// whole day would make its traffic look a hundred times smaller than it is.
func (s *Server) measuredTraffic(ctx context.Context, tenant string, window time.Duration) (time.Duration, error) {
	now := time.Now()
	since := now.Add(-window)
	from, err := s.flowStore.MeasuredFrom(ctx, tenant, since)
	if err != nil {
		return 0, err
	}
	// The first flow describes a minute or so before it. Less than that is not worth a remark.
	if from.IsZero() || from.Sub(since) < window/20 {
		return window, nil
	}
	return max(now.Sub(from), time.Minute), nil
}

// topTraffic reads the largest contributors of a window, with what each is called, and
// a series for the first few of them. The store is asked for one more than the limit, so
// that the answer can say whether there are more.
func (s *Server) topTraffic(ctx context.Context, q flowstore.TopQuery) ([]flowstore.TopRow, []flowstore.SeriesPoint, bool, error) {
	limit := q.Limit
	q.Limit = limit + 1
	var sites flowSites
	if usesSites(q) {
		var err error
		if sites, err = s.flowSites(ctx, q.TenantID); err != nil {
			return nil, nil, false, err
		}
		q.Sites = sites.sites
	}
	rows, err := s.flowStore.TopTalkers(ctx, q)
	if err != nil {
		return nil, nil, false, apierror.BadRequest(err.Error())
	}
	rows, truncated := trimVerdictItems(rows, limit)
	series, err := s.flowStore.TopSeries(ctx, q, rows)
	if err != nil {
		return nil, nil, false, apierror.BadRequest(err.Error())
	}
	// The words come last: a key's detail also picks its series.
	for i := range rows {
		if words := sites.describe(q.By, rows[i].Key); words != "" {
			rows[i].Detail = words
		}
	}
	for i := range series {
		if words := sites.describe(q.By, series[i].Key); words != "" {
			series[i].Detail = words
		}
	}
	return rows, series, truncated, nil
}

// flowFiltersParam parses repeated filter=<field>:<value> parameters. SplitN
// preserves IPv6 values; field/value semantics are normalized again in the
// store so every caller (not only HTTP) gets the same fail-closed validation.
func flowFiltersParam(r *http.Request) ([]flowstore.Filter, error) {
	raw := r.URL.Query()["filter"]
	if len(raw) > 12 {
		return nil, apierror.BadRequest("too many flow filters (max 12)")
	}
	filters := make([]flowstore.Filter, 0, len(raw))
	for _, encoded := range raw {
		parts := strings.SplitN(encoded, ":", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return nil, apierror.BadRequest("invalid flow filter: want field:value")
		}
		filters = append(filters, flowstore.Filter{
			Field: flowstore.FilterField(strings.TrimSpace(parts[0])),
			Value: strings.TrimSpace(parts[1]),
		})
	}
	return filters, nil
}

// handleFlowCapacity serves GET /v1/flows/capacity — per-exporter/interface
// throughput buckets. Query: exporter=, direction=in|out, window=1h, bucket=3m.
func (s *Server) handleFlowCapacity(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	window, err := windowParam(r, "window", time.Hour)
	if err != nil {
		return err
	}
	bucket, err := windowParam(r, "bucket", 0)
	if err != nil {
		return err
	}
	points, err := s.flowStore.Capacity(r.Context(), flowstore.CapacityQuery{
		TenantID:  tid,
		Exporter:  r.URL.Query().Get("exporter"),
		Direction: r.URL.Query().Get("direction"),
		Window:    window,
		Bucket:    bucket,
	})
	if err != nil {
		return apierror.BadRequest(err.Error())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":          points,
		"ingest_running": s.flowIngestRunning(),
	})
	return nil
}

// handleFlowAnomalies serves GET /v1/flows/anomalies — interfaces whose latest
// bucket departs from their own baseline. Query: window=1h, bucket=, k=3,
// min_bps=1000, exporter=, direction=.
func (s *Server) handleFlowAnomalies(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	window, err := windowParam(r, "window", time.Hour)
	if err != nil {
		return err
	}
	bucket, err := windowParam(r, "bucket", 0)
	if err != nil {
		return err
	}
	k, err := floatParam(r, "k", 0)
	if err != nil {
		return err
	}
	minBps, err := floatParam(r, "min_bps", 0)
	if err != nil {
		return err
	}
	anomalies, err := s.flowStore.Anomalies(r.Context(), flowstore.AnomalyQuery{
		TenantID:    tid,
		Exporter:    r.URL.Query().Get("exporter"),
		Direction:   r.URL.Query().Get("direction"),
		Window:      window,
		Bucket:      bucket,
		Sensitivity: k,
		MinBps:      minBps,
	})
	if err != nil {
		return apierror.BadRequest(err.Error())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":          anomalies,
		"ingest_running": s.flowIngestRunning(),
	})
	return nil
}

// windowParam parses a duration query parameter (default when absent).
func windowParam(r *http.Request, name string, def time.Duration) (time.Duration, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, apierror.BadRequest("invalid " + name + ": want a positive Go duration like 30m")
	}
	return d, nil
}

// intParam parses a positive integer query parameter.
func intParam(r *http.Request, name string, def int) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, apierror.BadRequest("invalid " + name + ": want a positive integer")
	}
	return n, nil
}

// floatParam parses a positive float query parameter.
func floatParam(r *http.Request, name string, def float64) (float64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		return 0, apierror.BadRequest("invalid " + name + ": want a non-negative number")
	}
	return f, nil
}
