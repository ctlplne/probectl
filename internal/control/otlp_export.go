// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/otel/otlp"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A tenant can have its test results sent to its own OpenTelemetry collector, or to the
// service it uses for monitoring. They are read from the metrics store, so a receiver that
// is away gets what it missed when it is back, and it never holds up another tenant.

const (
	otlpExportEvery = 30 * time.Second
	// A result takes a moment to reach the store. What comes later than this is not sent.
	otlpExportLag = time.Minute
	// How much a receiver that was away gets afterwards.
	otlpExportCatchUp = time.Hour
	// How much goes out in one message, by time and by values.
	otlpExportStep   = 5 * time.Minute
	otlpExportPoints = 5000
	otlpExportBytes  = 64 << 20
	otlpExportPause  = time.Minute // after a failure
	otlpExportTurn   = time.Minute // for one tenant
	otlpExportAtOnce = 8           // tenants
)

// messageHeaders say how a message travels, so no receiver can ask for them.
var messageHeaders = []string{"Host", "Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Te", "Trailer", "Upgrade", "Expect"}

type otlpExportView struct {
	Configured bool       `json:"configured"`
	Endpoint   string     `json:"endpoint,omitempty"`
	Header     string     `json:"header,omitempty"`
	HasSecret  bool       `json:"has_secret"`
	Enabled    bool       `json:"enabled"`
	LastSentAt *time.Time `json:"last_sent_at,omitempty"`
	FailedAt   *time.Time `json:"failed_at,omitempty"`
	Problem    string     `json:"problem,omitempty"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
}

func viewOTLPExport(e store.OTLPExport) otlpExportView {
	return otlpExportView{Configured: true, Endpoint: e.Endpoint, Header: e.Header, HasSecret: e.Secret != "", Enabled: e.Enabled,
		LastSentAt: e.LastSentAt, FailedAt: e.FailedAt, Problem: e.Problem, UpdatedAt: &e.UpdatedAt}
}

type otlpExportRequest struct {
	Endpoint string `json:"endpoint"`
	Header   string `json:"header"`
	// Secret may be left out in a change: the stored one stays with its address and header.
	Secret  string `json:"secret"`
	Enabled *bool  `json:"enabled"`
}

func (req otlpExportRequest) export(known store.OTLPExport) (store.OTLPExport, error) {
	e := store.OTLPExport{Endpoint: strings.TrimRight(strings.TrimSpace(req.Endpoint), "/"),
		Header: textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(req.Header)), Secret: strings.TrimSpace(req.Secret), Enabled: req.Enabled == nil || *req.Enabled}
	u, err := url.Parse(e.Endpoint)
	if err != nil || len(e.Endpoint) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return e, apierror.Validation("endpoint is the https address that takes OpenTelemetry over HTTP, such as https://collector.example.com:4318")
	}
	if e.Secret == "" && e.Endpoint == known.Endpoint && e.Header == known.Header {
		e.Secret = known.Secret
	}
	if e.Secret != "" {
		e.Header = cmp.Or(e.Header, "Authorization")
	}
	switch {
	case e.Header == "":
	case len(e.Header) > 128 || !httpguts.ValidHeaderFieldName(e.Header) || !httpguts.ValidHeaderFieldValue(e.Secret) || len(e.Secret) > 4096:
		return e, apierror.Validation("header and secret must be a header that HTTP can carry, such as Authorization and Bearer followed by a token")
	case strings.HasPrefix(e.Header, "Content-") || slices.Contains(messageHeaders, e.Header):
		return e, apierror.Validation("this header belongs to the message itself; use the one that your receiver asks for")
	case e.Secret == "":
		return e, apierror.Validation("give the header a value, or leave both out")
	}
	return e, nil
}

func (s *Server) handleGetOTLPExport(w http.ResponseWriter, r *http.Request) error {
	view := otlpExportView{}
	if s.pool != nil {
		err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			found, err := (store.OTLPExports{}).Get(ctx, sc)
			if err == nil {
				view = viewOTLPExport(found)
			}
			return err
		})
		if refusal, ok := apierror.As(err); err != nil && (!ok || refusal.Kind != apierror.KindNotFound) {
			return err
		}
	}
	writeJSON(w, http.StatusOK, view)
	return nil
}

func (s *Server) handlePutOTLPExport(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("sending results needs the database")
	}
	var req otlpExportRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	approved, err := s.internalDestinationsFor(r.Context())
	if err != nil {
		return err
	}
	var saved store.OTLPExport
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		known, err := (store.OTLPExports{}).Get(ctx, sc)
		if refusal, ok := apierror.As(err); err != nil && (!ok || refusal.Kind != apierror.KindNotFound) {
			return err
		}
		e, err := req.export(known)
		if err != nil {
			return err
		}
		if err := guardOutboundWebhookURL(e.Endpoint, approved); err != nil {
			return apierror.Validation("endpoint must be on a public host, or on an internal destination that a tenant admin approved under Admin → Operations & support → Internal destinations")
		}
		if saved, err = (store.OTLPExports{}).Save(ctx, sc, e); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "otlp.export_update", sc.Tenant.String(), map[string]any{"endpoint": saved.Endpoint, "header": saved.Header, "enabled": saved.Enabled})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, viewOTLPExport(saved))
	return nil
}

func (s *Server) handleDeleteOTLPExport(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("sending results needs the database")
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := (store.OTLPExports{}).Delete(ctx, sc); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "otlp.export_delete", sc.Tenant.String(), nil)
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// handleTestOTLPExport sends one made-up measurement and says whether it arrived.
func (s *Server) handleTestOTLPExport(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("sending results needs the database")
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	var e store.OTLPExport
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		if e, err = (store.OTLPExports{}).Get(ctx, sc); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "otlp.export_test", sc.Tenant.String(), map[string]any{"endpoint": e.Endpoint})
	}); err != nil {
		return err
	}
	failed := sendOTLP(r.Context(), s.alertChannelDeps, tenant, e, []otlp.ProbeSeries{{Metric: otlp.ProbeMetricPrefix + "success",
		Attributes: map[string]string{otel.AttrTenantID: tenant, otel.AttrCanaryType: "test", otel.AttrTestName: "A test message from probectl"},
		Points:     []otlp.ProbePoint{{At: time.Now(), Value: 1}}}})
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if failed != nil {
			return (store.OTLPExports{}).Failed(ctx, sc, e.UpdatedAt, otlpProblem(failed))
		}
		return (store.OTLPExports{}).Sent(ctx, sc, e.UpdatedAt, e.SentUntil, true)
	}); err != nil {
		return err
	}
	if failed != nil {
		return apierror.Unavailable("the test did not arrive: " + otlpProblem(failed)).Wrap(failed)
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"accepted": true})
	return nil
}

// sendOTLP sends measurements to a tenant's receiver over the guarded client that its
// other deliveries use.
func sendOTLP(ctx context.Context, deps alert.ChannelDeps, tenant string, e store.OTLPExport, series []otlp.ProbeSeries) error {
	client := deps.HTTPClient
	if deps.InternalClient != nil {
		internal, err := deps.InternalClient(ctx, tenant, e.Endpoint)
		if err != nil {
			return err
		}
		if internal != nil {
			client = internal
		}
	}
	if client == nil {
		return errors.New("control: no outbound client")
	}
	if guarded, ok := client.(*http.Client); ok {
		// The header is for this address only.
		own := *guarded
		own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &own
	}
	header := map[string]string{}
	if e.Header != "" {
		header[e.Header] = e.Secret
	}
	exporter, err := otlp.NewHTTPExporter(otlp.ExporterConfig{Endpoint: e.Endpoint, Client: client, Header: header})
	if err != nil {
		return err
	}
	for len(series) > 0 {
		n, points := 0, 0
		for n < len(series) && (n == 0 || points+len(series[n].Points) <= otlpExportPoints) {
			points += len(series[n].Points)
			n++
		}
		if err := exporter.ExportMetrics(ctx, otlp.MetricsForSeries(series[:n])); err != nil {
			return err
		}
		series = series[n:]
	}
	return nil
}

// otlpProblem says in a few words why results did not arrive.
func otlpProblem(err error) string {
	var refused *otlp.StatusError
	if !errors.As(err, &refused) {
		return alert.DeliveryProblem(err)
	}
	switch refused.Status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Sprintf("the receiver did not accept the key (%d)", refused.Status)
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return fmt.Sprintf("nothing takes OpenTelemetry metrics at this address (%d)", refused.Status)
	default:
		return fmt.Sprintf("the receiver answered with status %d", refused.Status)
	}
}

// OTLPExporter sends the tenants' test results to where each of them wants them.
type OTLPExporter struct {
	server *Server
	deps   alert.ChannelDeps
	log    *slog.Logger
	now    func() time.Time
}

// NewOTLPExporter builds the exporter. It reads through server and sends the way
// notification channels do.
func NewOTLPExporter(server *Server, deps alert.ChannelDeps, log *slog.Logger) *OTLPExporter {
	return &OTLPExporter{server: server, deps: deps, log: log, now: time.Now}
}

// Run sends what is new until ctx ends. One replica does this at a time.
func (e *OTLPExporter) Run(ctx context.Context) error {
	ticker := time.NewTicker(otlpExportEvery)
	defer ticker.Stop()
	for {
		if err := e.look(ctx); err != nil && ctx.Err() == nil {
			e.log.Warn("sending results to OpenTelemetry: some tenants could not be served", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (e *OTLPExporter) look(ctx context.Context) error {
	tenants, err := store.NewTenants(e.server.pool).List(ctx)
	if err != nil {
		return err
	}
	var (
		wait   sync.WaitGroup
		mu     sync.Mutex
		failed error
		free   = make(chan struct{}, otlpExportAtOnce)
	)
	for _, tenant := range tenants {
		if tenant.Status != "active" {
			continue
		}
		free <- struct{}{}
		wait.Add(1)
		go func() {
			defer func() { <-free; wait.Done() }()
			ctx, cancel := context.WithTimeout(ctx, otlpExportTurn)
			defer cancel()
			if err := e.serve(ctx, tenant.ID); err != nil {
				mu.Lock()
				failed = errors.Join(failed, fmt.Errorf("tenant %s: %w", tenant.ID, err))
				mu.Unlock()
			}
		}()
	}
	wait.Wait()
	return failed
}

func (e *OTLPExporter) serve(ctx context.Context, tenant string) error {
	var to store.OTLPExport
	tests, agents := map[string]string{}, map[string]string{}
	now := e.now()
	wanted := false
	err := e.server.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		if to, err = (store.OTLPExports{}).Get(ctx, sc); err != nil {
			return err
		}
		if wanted = to.Enabled && (to.FailedAt == nil || now.Sub(*to.FailedAt) >= otlpExportPause); !wanted {
			return nil
		}
		if tests, err = (store.Tests{}).AllNames(ctx, sc); err != nil {
			return err
		}
		agents, err = (store.Agents{}).AllNames(ctx, sc)
		return err
	})
	if refusal, ok := apierror.As(err); ok && refusal.Kind == apierror.KindNotFound {
		return nil
	}
	if err != nil || !wanted {
		return err
	}
	through := now.Add(-otlpExportLag).Truncate(time.Millisecond)
	from := to.SentUntil.Truncate(time.Millisecond)
	if oldest := through.Add(-otlpExportCatchUp); from.Before(oldest) {
		from = oldest
	}
	for from.Before(through) {
		until := from.Add(otlpExportStep)
		if until.After(through) {
			until = through
		}
		series, err := e.read(ctx, tenant, from, until, tests, agents)
		if err != nil {
			return err
		}
		if len(series) > 0 {
			if failed := sendOTLP(ctx, e.deps, tenant, to, series); failed != nil {
				e.log.Warn("results did not reach a tenant's OpenTelemetry receiver", "tenant_id", tenant, "error", otlpProblem(failed))
				return e.server.inTenantID(context.WithoutCancel(ctx), tenant, func(ctx context.Context, sc tenancy.Scope) error {
					return (store.OTLPExports{}).Failed(ctx, sc, to.UpdatedAt, otlpProblem(failed))
				})
			}
		}
		if err := e.server.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
			return (store.OTLPExports{}).Sent(ctx, sc, to.UpdatedAt, until, len(series) > 0)
		}); err != nil {
			return err
		}
		from = until
	}
	return nil
}

// read returns what was measured in (from, until], under the names people gave.
func (e *OTLPExporter) read(ctx context.Context, tenant string, from, until time.Time, tests, agents map[string]string) ([]otlp.ProbeSeries, error) {
	var (
		stored []promapi.ResultSeries
		err    error
	)
	switch local, ok := e.server.tsdbWriter.(promSnapshotter); {
	case ok:
		stored, err = promapi.RawFamily(local.Snapshot(), tenant, otlp.ProbeMetricPrefix, from, until)
	case e.server.promUpstream != nil:
		stored, err = e.server.promUpstream.ReadRawFamily(ctx, tenant, otlp.ProbeMetricPrefix, from, until, otlpExportBytes)
	}
	if err != nil {
		return nil, err
	}
	out := make([]otlp.ProbeSeries, 0, len(stored))
	for _, one := range stored {
		if len(one.Points) == 0 || one.Labels[promapi.TenantLabel] != tenant {
			continue
		}
		attributes := otel.StoredAttributes(one.Labels)
		for attr, name := range map[string]string{otel.AttrTestName: tests[one.Labels["test_id"]], otel.AttrAgentName: agents[one.Labels["agent_id"]]} {
			if name != "" {
				attributes[attr] = name
			}
		}
		points := make([]otlp.ProbePoint, len(one.Points))
		for i, p := range one.Points {
			points[i] = otlp.ProbePoint{At: time.UnixMilli(p.TimeMillis), Value: p.Value}
		}
		out = append(out, otlp.ProbeSeries{Metric: one.Metric, Attributes: attributes, Points: points})
	}
	return out, nil
}
