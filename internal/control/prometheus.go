// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/version"
)

// Prometheus-compatible surfaces (S40, F30): the Grafana datasource API
// (/v1/grafana/api/v1/*), the federation endpoint (/v1/prometheus/federate),
// and the remote-write receiver (/v1/prometheus/write).
//
// Tenant boundary: every query is parsed into a strict selector and
// tenant-forced (promapi.ForceTenant) BEFORE evaluation — locally over the
// in-memory store, or forwarded upstream as the canonical reconstruction
// (never raw caller input). Remote-write overwrites any tenant_id label with
// the authenticated caller's tenant. RBAC: reads require metrics.read, writes
// metrics.write — enforced by the route table like every /v1 route, after the
// tenant boundary (docs/guardrails.md G7-1, 5).

// maxRemoteWriteBody caps the compressed remote-write request body.
const maxRemoteWriteBody = 8 << 20 // 8 MiB

// promSnapshotter is the local query side (tsdb.Memory in lightweight mode).
type promSnapshotter interface{ Snapshot() []tsdb.Series }

// WithTSDB attaches the metrics writer backing the Prometheus-compatible
// surfaces. In memory mode queries evaluate locally; in prometheus mode the
// canonical selectors are forwarded to the backing TSDB. Returns s for chaining.
func (s *Server) WithTSDB(w tsdb.Writer) *Server {
	if w != nil {
		s.tsdbWriter = w
		s.tsdbIngestWriter = w
		if s.cfg.TSDBMode == "prometheus" && s.cfg.TSDBURL != "" {
			s.promUpstream = promapi.NewUpstream(s.cfg.TSDBURL)
		}
		s.rebuildAnalyzer()
	}
	return s
}

// WithPromUpstream replaces the Prometheus query proxy selected by WithTSDB.
// The serve builder uses this seam to share the same certificate-verifying,
// origin/path-bound credential snapshot used by remote write. A nil upstream
// is ignored so memory-mode callers keep their local query behavior.
func (s *Server) WithPromUpstream(upstream *promapi.Upstream) *Server {
	if upstream != nil {
		s.promUpstream = upstream
	}
	return s
}

// WithTSDBIngest replaces only the tenant-owned remote-write seam. Queries keep
// the concrete TSDB selected by WithTSDB, while production can attach the
// durable lifecycle writer fence without hiding snapshot/upstream capabilities.
func (s *Server) WithTSDBIngest(w tsdb.Writer) *Server {
	if w != nil {
		s.tsdbIngestWriter = w
	}
	return s
}

// promReady reports whether a metrics backend is attached; when not, handlers
// answer with a Prometheus-shaped 503 (fail closed, Grafana shows the message).
func (s *Server) promReady(w http.ResponseWriter) bool {
	if s.tsdbWriter == nil {
		promapi.WriteError(w, http.StatusServiceUnavailable, "unavailable",
			"metrics store not configured (control plane started without a TSDB)")
		return false
	}
	return true
}

// promParseTime parses a Prometheus API timestamp (float seconds or RFC 3339).
func promParseTime(v string, def time.Time) (time.Time, error) {
	if v == "" {
		return def, nil
	}
	if f, err := strconv.ParseFloat(v, 64); err == nil {
		return time.UnixMilli(int64(f * 1000)), nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", v)
}

// promSelectors parses + tenant-forces every match[] parameter.
func (s *Server) promSelectors(r *http.Request, tenant string) ([]promapi.Selector, error) {
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("invalid form: %v", err)
	}
	matches := r.Form["match[]"]
	if len(matches) == 0 {
		// An unscoped discovery query: everything in the caller's tenant.
		return []promapi.Selector{promapi.ForceTenant(promapi.Selector{}, tenant)}, nil
	}
	sels := make([]promapi.Selector, 0, len(matches))
	for _, m := range matches {
		sel, err := promapi.ParseSelector(m)
		if err != nil {
			return nil, err
		}
		if sel, err = s.selectByName(r.Context(), tenant, promapi.ForceTenant(sel, tenant)); err != nil {
			return nil, err
		}
		sels = append(sels, sel)
	}
	return sels, nil
}

// handlePromQuery serves GET+POST /v1/grafana/api/v1/query (instant queries).
func (s *Server) handlePromQuery(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginPanelQuery(w, r) // per-tenant query-cost guard (S-T7)
	if err != nil {
		return err
	}
	defer release()
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if !s.promReady(w) {
		return nil
	}
	expr := r.FormValue("query")
	// Grafana's datasource health check sends the constant expression "1+1".
	if strings.ReplaceAll(expr, " ", "") == "1+1" {
		promapi.WriteSuccess(w, promapi.ScalarData(float64(time.Now().UnixMilli())/1000.0, 2))
		return nil
	}
	sel, perr := promapi.ParseSelector(expr)
	if perr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", perr.Error())
		return nil
	}
	forced, perr := s.selectByName(r.Context(), tid, promapi.ForceTenant(sel, tid))
	if perr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", perr.Error())
		return nil
	}
	at, terr := promParseTime(r.FormValue("time"), time.Now())
	if terr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", terr.Error())
		return nil
	}
	if flows, ferr := flowRateOf(forced); flows != nil {
		return s.writeFlowRatesNow(w, r, tid, flows, ferr, at, promapi.VectorData)
	}
	if snap, ok := s.tsdbWriter.(promSnapshotter); ok {
		res, qerr := promapi.Instant(snap.Snapshot(), forced, at, 0, 0)
		if qerr != nil {
			promapi.WriteError(w, http.StatusUnprocessableEntity, "execution", qerr.Error())
			return nil
		}
		promapi.WriteSuccess(w, promapi.VectorData(s.nameSeries(r.Context(), tid, res)))
		return nil
	}
	return s.promForwardVector(w, r, tid, func() (promapi.Result, error) {
		return s.promUpstream.QueryInstant(r.Context(), forced, at)
	})
}

// handlePromQueryRange serves GET+POST /v1/grafana/api/v1/query_range.
func (s *Server) handlePromQueryRange(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginPanelQuery(w, r) // per-tenant query-cost guard (S-T7)
	if err != nil {
		return err
	}
	defer release()
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if !s.promReady(w) {
		return nil
	}
	sel, perr := promapi.ParseSelector(r.FormValue("query"))
	if perr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", perr.Error())
		return nil
	}
	forced, perr := s.selectByName(r.Context(), tid, promapi.ForceTenant(sel, tid))
	if perr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", perr.Error())
		return nil
	}
	now := time.Now()
	start, e1 := promParseTime(r.FormValue("start"), now.Add(-time.Hour))
	end, e2 := promParseTime(r.FormValue("end"), now)
	if e1 != nil || e2 != nil || end.Before(start) {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", "invalid start/end")
		return nil
	}
	// SCALE-011: cap the queryable window so a single unbounded range query
	// can't scan the whole TSDB and exhaust the query path for other tenants.
	const maxRange = 31 * 24 * time.Hour
	if end.Sub(start) > maxRange {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", "query range exceeds the 31-day maximum; narrow start/end")
		return nil
	}
	if flows, ferr := flowRateOf(forced); flows != nil {
		return s.writeFlowRates(w, r, tid, flows, ferr, start, end, r.FormValue("step"))
	}
	if snap, ok := s.tsdbWriter.(promSnapshotter); ok {
		res, qerr := promapi.Range(snap.Snapshot(), forced, start, end, 0)
		if qerr != nil {
			promapi.WriteError(w, http.StatusUnprocessableEntity, "execution", qerr.Error())
			return nil
		}
		promapi.WriteSuccess(w, promapi.MatrixData(s.nameSeries(r.Context(), tid, res)))
		return nil
	}
	return s.promForwardMatrix(w, r, tid, func() (promapi.Result, error) {
		return s.promUpstream.QueryRange(r.Context(), forced, start, end, r.FormValue("step"))
	})
}

// handlePromSeries serves GET+POST /v1/grafana/api/v1/series.
func (s *Server) handlePromSeries(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginPanelQuery(w, r) // per-tenant query-cost guard (S-T7)
	if err != nil {
		return err
	}
	defer release()
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if !s.promReady(w) {
		return nil
	}
	sels, perr := s.promSelectors(r, tid)
	if perr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", perr.Error())
		return nil
	}
	start, end, terr := promWindow(r)
	if terr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", terr.Error())
		return nil
	}
	if only, _ := asksForFlowRate(sels); only {
		flows, ferr := flowRateOf(sels[0])
		return s.writeFlowRatesNow(w, r, tid, flows, ferr, end, promapi.SeriesData)
	}
	if snap, ok := s.tsdbWriter.(promSnapshotter); ok {
		res, qerr := promapi.Series(snap.Snapshot(), sels, start, end, 0)
		if qerr != nil {
			promapi.WriteError(w, http.StatusUnprocessableEntity, "execution", qerr.Error())
			return nil
		}
		promapi.WriteSuccess(w, promapi.SeriesData(res))
		return nil
	}
	return s.promForwardSeries(w, tid, func() (promapi.Result, error) {
		return s.promUpstream.Series(r.Context(), sels, start, end)
	})
}

// handlePromLabels serves GET+POST /v1/grafana/api/v1/labels.
func (s *Server) handlePromLabels(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginPanelQuery(w, r) // per-tenant query-cost guard (S-T7)
	if err != nil {
		return err
	}
	defer release()
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if !s.promReady(w) {
		return nil
	}
	sels, perr := s.promSelectors(r, tid)
	if perr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", perr.Error())
		return nil
	}
	start, end, terr := promWindow(r)
	if terr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", terr.Error())
		return nil
	}
	if only, _ := asksForFlowRate(sels); only {
		if s.flowRatesReady(w, r, tid, nil) {
			promapi.WriteSuccess(w, flowRateLabelNames())
		}
		return nil
	}
	if snap, ok := s.tsdbWriter.(promSnapshotter); ok {
		names, qerr := promapi.LabelNames(snap.Snapshot(), sels, start, end, 0)
		if qerr != nil {
			promapi.WriteError(w, http.StatusUnprocessableEntity, "execution", qerr.Error())
			return nil
		}
		promapi.WriteSuccess(w, withValues(names, seriesNameLabels(names)))
		return nil
	}
	return s.promForwardLabelNames(w, r, tid, sels, start, end)
}

// handlePromLabelValues serves GET /v1/grafana/api/v1/label/{name}/values.
func (s *Server) handlePromLabelValues(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginPanelQuery(w, r) // per-tenant query-cost guard (S-T7)
	if err != nil {
		return err
	}
	defer release()
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if !s.promReady(w) {
		return nil
	}
	name := r.PathValue("name")
	// The tenant label's only visible value is the caller's own tenant.
	if name == promapi.TenantLabel {
		promapi.WriteSuccess(w, []string{tid})
		return nil
	}
	if names, ok := s.seriesNameValues(r.Context(), tid, name); ok {
		promapi.WriteSuccess(w, names)
		return nil
	}
	sels, perr := s.promSelectors(r, tid)
	if perr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", perr.Error())
		return nil
	}
	start, end, terr := promWindow(r)
	if terr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", terr.Error())
		return nil
	}
	only, among := asksForFlowRate(sels)
	if only {
		return s.writeFlowRateLabelValues(w, r, tid, name)
	}
	var flows []string
	if name == "__name__" && among && s.flowStore != nil && s.mayReadFlows(r.Context(), tid) {
		flows = []string{flowRateMetric}
	}
	if snap, ok := s.tsdbWriter.(promSnapshotter); ok {
		vals, qerr := promapi.LabelValues(snap.Snapshot(), name, sels, start, end, 0)
		if qerr != nil {
			promapi.WriteError(w, http.StatusUnprocessableEntity, "execution", qerr.Error())
			return nil
		}
		promapi.WriteSuccess(w, withValues(vals, flows))
		return nil
	}
	return s.promForwardLabelValues(w, r, tid, name, sels, start, end, flows)
}

// handlePromBuildInfo serves GET /v1/grafana/api/v1/status/buildinfo (Grafana
// probes it to pick a query-editor feature level).
func (s *Server) handlePromBuildInfo(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginPanelQuery(w, r) // per-tenant query-cost guard (S-T7)
	if err != nil {
		return err
	}
	defer release()
	if _, err := s.principalTenant(r); err != nil {
		return err
	}
	promapi.WriteSuccess(w, promapi.BuildInfoData(version.Get().String()))
	return nil
}

// handlePromMetadata serves GET /v1/grafana/api/v1/metadata (Grafana asks for
// metric metadata; probectl serves none yet — an empty success keeps it happy).
func (s *Server) handlePromMetadata(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginPanelQuery(w, r) // per-tenant query-cost guard (S-T7)
	if err != nil {
		return err
	}
	defer release()
	if _, err := s.principalTenant(r); err != nil {
		return err
	}
	promapi.WriteSuccess(w, map[string]any{})
	return nil
}

// handlePromFederate serves GET /v1/prometheus/federate — the federation
// scrape: the latest sample of every series matching match[], in the text
// exposition format, tenant-scoped.
func (s *Server) handlePromFederate(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginQuery(w, r) // per-tenant query-cost guard (S-T7)
	if err != nil {
		return err
	}
	defer release()
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if !s.promReady(w) {
		return nil
	}
	sels, perr := s.promSelectors(r, tid)
	if perr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", perr.Error())
		return nil
	}
	now := time.Now()
	// One exposition names a series once, however many match[] selectors it
	// satisfies: a repeated sample line is invalid exposition, and a scraper
	// drops or rejects it.
	var out []promapi.ResultSeries
	seen := map[string]bool{}
	union := func(series []promapi.ResultSeries) {
		for _, rs := range series {
			k := rs.Metric + "\x00" + fmt.Sprint(rs.Labels)
			if !seen[k] {
				seen[k] = true
				out = append(out, rs)
			}
		}
	}
	if snap, ok := s.tsdbWriter.(promSnapshotter); ok {
		snapshot := snap.Snapshot()
		for _, sel := range sels {
			res, qerr := promapi.Instant(snapshot, sel, now, 0, 0)
			if qerr != nil {
				promapi.WriteError(w, http.StatusUnprocessableEntity, "execution", qerr.Error())
				return nil
			}
			union(res)
		}
	} else if s.promUpstream != nil {
		for _, sel := range sels {
			res, ferr := s.promUpstream.QueryInstant(r.Context(), sel, now)
			if ferr != nil {
				promapi.WriteError(w, http.StatusBadGateway, "upstream", ferr.Error())
				return nil
			}
			series, derr := decodeUpstreamVector(res.Body)
			if derr != nil {
				promapi.WriteError(w, http.StatusBadGateway, "upstream", derr.Error())
				return nil
			}
			union(tenantFilteredSeries(series, tid))
		}
	} else {
		promapi.WriteError(w, http.StatusServiceUnavailable, "unavailable", "no local metrics store and no upstream TSDB")
		return nil
	}
	w.Header().Set("Content-Type", promapi.FederationContentType)
	// The exposition is text, not JSON: declaring it an attachment is what makes
	// `probectl metric federate` print it as served. A scraping Prometheus
	// ignores the header.
	w.Header().Set("Content-Disposition", `attachment; filename="probectl-federate.prom"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	return promapi.WriteFederation(w, out)
}

// handlePromWrite serves POST /v1/prometheus/write — the remote-write ingest.
// The payload is untrusted: size-, series-, sample-, and label-capped, and the
// tenant label is forced to the authenticated caller's tenant.
func (s *Server) handlePromWrite(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if !s.promReady(w) {
		return nil
	}
	body, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRemoteWriteBody))
	if rerr != nil {
		promapi.WriteError(w, http.StatusRequestEntityTooLarge, "bad_data",
			fmt.Sprintf("body exceeds %d bytes or is unreadable", maxRemoteWriteBody))
		return nil
	}
	// TEN-04 / SCALE-003: per-tenant fairness admission on the shared memory-TSDB
	// byte wall — the same contract OTLP ingest applies (internal/pipeline/otlp.go).
	// Charge the payload bytes BEFORE the decode, so a remote-write flood cannot
	// make one tenant's writes evict another tenant's series; over-rate writes get
	// a 429 (Prometheus remote-write backs off on it) instead of silently starving
	// a neighbor (docs/guardrails.md G7-1).
	if s.fairnessGate != nil && !s.fairnessGate.AdmitN(r.Context(), tid, fairness.MeterBytes, int64(len(body))) {
		w.Header().Set("Retry-After", "1")
		promapi.WriteError(w, http.StatusTooManyRequests, "throttled",
			"tenant remote-write byte rate exceeded — retry shortly")
		return nil
	}
	series, derr := promapi.DecodeRemoteWrite(body, tid, promapi.WriteLimits{})
	if derr != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", derr.Error())
		return nil
	}
	// SCALE-003: shed the decoded series against the per-tenant series meter
	// BEFORE the store write (identical to the OTLP series meter), so the shared
	// TSDB write path stays fair across tenants.
	if s.fairnessGate != nil && !s.fairnessGate.AdmitN(r.Context(), tid, fairness.MeterOTLPSeries, int64(len(series))) {
		w.Header().Set("Retry-After", "1")
		promapi.WriteError(w, http.StatusTooManyRequests, "throttled",
			"tenant remote-write series rate exceeded — retry shortly")
		return nil
	}
	if err := s.tsdbIngestWriter.Write(r.Context(), series); err != nil {
		promapi.WriteError(w, http.StatusInternalServerError, "internal", "tsdb write failed")
		s.log.Error("remote-write persist failed", "error", err, "tenant_id", tid)
		return nil
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) promForwardResult(w http.ResponseWriter, call func() (promapi.Result, error)) (promapi.Result, bool) {
	if s.promUpstream == nil {
		promapi.WriteError(w, http.StatusServiceUnavailable, "unavailable",
			"metrics queries need the in-memory TSDB or PROBECTL_TSDB_MODE=prometheus with PROBECTL_TSDB_URL")
		return promapi.Result{}, false
	}
	res, err := call()
	if err != nil {
		promapi.WriteError(w, http.StatusBadGateway, "upstream", err.Error())
		return promapi.Result{}, false
	}
	if res.Status < 200 || res.Status >= 300 {
		w.Header().Set("Content-Type", res.ContentType)
		w.WriteHeader(res.Status)
		_, _ = w.Write(res.Body)
		return promapi.Result{}, false
	}
	return res, true
}

func (s *Server) promForwardVector(w http.ResponseWriter, r *http.Request, tenant string, call func() (promapi.Result, error)) error {
	res, ok := s.promForwardResult(w, call)
	if !ok {
		return nil
	}
	series, err := decodeUpstreamVector(res.Body)
	if err != nil {
		promapi.WriteError(w, http.StatusBadGateway, "upstream", err.Error())
		return nil
	}
	promapi.WriteSuccess(w, promapi.VectorData(s.nameSeries(r.Context(), tenant, tenantFilteredSeries(series, tenant))))
	return nil
}

func (s *Server) promForwardMatrix(w http.ResponseWriter, r *http.Request, tenant string, call func() (promapi.Result, error)) error {
	res, ok := s.promForwardResult(w, call)
	if !ok {
		return nil
	}
	series, err := decodeUpstreamMatrix(res.Body)
	if err != nil {
		promapi.WriteError(w, http.StatusBadGateway, "upstream", err.Error())
		return nil
	}
	promapi.WriteSuccess(w, promapi.MatrixData(s.nameSeries(r.Context(), tenant, tenantFilteredSeries(series, tenant))))
	return nil
}

func (s *Server) promForwardSeries(w http.ResponseWriter, tenant string, call func() (promapi.Result, error)) error {
	res, ok := s.promForwardResult(w, call)
	if !ok {
		return nil
	}
	series, err := decodeUpstreamSeries(res.Body)
	if err != nil {
		promapi.WriteError(w, http.StatusBadGateway, "upstream", err.Error())
		return nil
	}
	promapi.WriteSuccess(w, promapi.SeriesData(tenantFilteredSeries(series, tenant)))
	return nil
}

func (s *Server) promForwardLabelNames(w http.ResponseWriter, r *http.Request, tenant string, sels []promapi.Selector, start, end time.Time) error {
	res, ok := s.promForwardResult(w, func() (promapi.Result, error) {
		return s.promUpstream.Series(r.Context(), sels, start, end)
	})
	if !ok {
		return nil
	}
	series, err := decodeUpstreamSeries(res.Body)
	if err != nil {
		promapi.WriteError(w, http.StatusBadGateway, "upstream", err.Error())
		return nil
	}
	names := labelNamesFromSeries(tenantFilteredSeries(series, tenant))
	promapi.WriteSuccess(w, withValues(names, seriesNameLabels(names)))
	return nil
}

func (s *Server) promForwardLabelValues(w http.ResponseWriter, r *http.Request, tenant, name string, sels []promapi.Selector, start, end time.Time, more []string) error {
	res, ok := s.promForwardResult(w, func() (promapi.Result, error) {
		return s.promUpstream.Series(r.Context(), sels, start, end)
	})
	if !ok {
		return nil
	}
	series, err := decodeUpstreamSeries(res.Body)
	if err != nil {
		promapi.WriteError(w, http.StatusBadGateway, "upstream", err.Error())
		return nil
	}
	vals := labelValuesFromSeries(tenantFilteredSeries(series, tenant), name)
	promapi.WriteSuccess(w, withValues(vals, more))
	return nil
}

func tenantFilteredSeries(series []promapi.ResultSeries, tenant string) []promapi.ResultSeries {
	out := series[:0]
	for _, rs := range series {
		if rs.Labels[promapi.TenantLabel] == tenant {
			out = append(out, rs)
		}
	}
	return out
}

func labelNamesFromSeries(series []promapi.ResultSeries) []string {
	set := map[string]bool{"__name__": true}
	for _, rs := range series {
		for k := range rs.Labels {
			set[k] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func labelValuesFromSeries(series []promapi.ResultSeries, name string) []string {
	set := map[string]bool{}
	for _, rs := range series {
		if name == "__name__" {
			set[rs.Metric] = true
			continue
		}
		if v, ok := rs.Labels[name]; ok {
			set[v] = true
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// promWindow reads optional start/end bounds (defaults: last hour).
func promWindow(r *http.Request) (time.Time, time.Time, error) {
	now := time.Now()
	start, err := promParseTime(r.FormValue("start"), now.Add(-time.Hour))
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	end, err := promParseTime(r.FormValue("end"), now)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return start, end, nil
}

// decodeUpstreamVector decodes a Prometheus instant-query JSON response into
// result series (for federation text rendering in upstream mode).
func decodeUpstreamVector(body []byte) ([]promapi.ResultSeries, error) {
	var resp struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string `json:"metric"`
				Value  []json.RawMessage `json:"value"` // [seconds(float), "value"(string)]
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("upstream response: %v", err)
	}
	if resp.Status != "success" || resp.Data.ResultType != "vector" {
		return nil, fmt.Errorf("upstream returned %s/%s", resp.Status, resp.Data.ResultType)
	}
	out := make([]promapi.ResultSeries, 0, len(resp.Data.Result))
	for _, item := range resp.Data.Result {
		if len(item.Value) != 2 {
			continue
		}
		var secs float64
		var valStr string
		if json.Unmarshal(item.Value[0], &secs) != nil || json.Unmarshal(item.Value[1], &valStr) != nil {
			continue
		}
		val, _ := strconv.ParseFloat(valStr, 64)
		rs := promapi.ResultSeries{
			Metric: item.Metric["__name__"],
			Labels: map[string]string{},
			Points: []promapi.Point{{TimeMillis: int64(secs * 1000), Value: val}},
		}
		for k, v := range item.Metric {
			if k != "__name__" {
				rs.Labels[k] = v
			}
		}
		out = append(out, rs)
	}
	return out, nil
}

func decodeUpstreamMatrix(body []byte) ([]promapi.ResultSeries, error) {
	var resp struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string   `json:"metric"`
				Values [][]json.RawMessage `json:"values"` // [[seconds(float), "value"(string)]]
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("upstream response: %v", err)
	}
	if resp.Status != "success" || resp.Data.ResultType != "matrix" {
		return nil, fmt.Errorf("upstream returned %s/%s", resp.Status, resp.Data.ResultType)
	}
	out := make([]promapi.ResultSeries, 0, len(resp.Data.Result))
	for _, item := range resp.Data.Result {
		rs := promapi.ResultSeries{
			Metric: item.Metric["__name__"],
			Labels: map[string]string{},
		}
		for k, v := range item.Metric {
			if k != "__name__" {
				rs.Labels[k] = v
			}
		}
		for _, pair := range item.Values {
			if len(pair) != 2 {
				continue
			}
			var secs float64
			var valStr string
			if json.Unmarshal(pair[0], &secs) != nil || json.Unmarshal(pair[1], &valStr) != nil {
				continue
			}
			val, _ := strconv.ParseFloat(valStr, 64)
			rs.Points = append(rs.Points, promapi.Point{TimeMillis: int64(secs * 1000), Value: val})
		}
		out = append(out, rs)
	}
	return out, nil
}

func decodeUpstreamSeries(body []byte) ([]promapi.ResultSeries, error) {
	var resp struct {
		Status string              `json:"status"`
		Data   []map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("upstream response: %v", err)
	}
	if resp.Status != "success" {
		return nil, fmt.Errorf("upstream returned %s", resp.Status)
	}
	out := make([]promapi.ResultSeries, 0, len(resp.Data))
	for _, labels := range resp.Data {
		rs := promapi.ResultSeries{Metric: labels["__name__"], Labels: map[string]string{}}
		for k, v := range labels {
			if k != "__name__" {
				rs.Labels[k] = v
			}
		}
		out = append(out, rs)
	}
	return out, nil
}
