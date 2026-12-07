// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otlp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
)

// newBufconnReceiver starts an in-process OTLP/gRPC MetricsService (auth
// interceptor + sink) over bufconn and returns its listener.
func newBufconnReceiver(t *testing.T, auth Authenticator, sink Sink) *bufconn.Listener {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.UnaryInterceptor(authUnaryInterceptor(auth)))
	colmetricspb.RegisterMetricsServiceServer(srv, newMetricsService(sink))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis
}

func TestGRPCExporterRequiresTLS(t *testing.T) {
	if _, err := NewGRPCExporter(ExporterConfig{Endpoint: "collector:4317"}); err == nil {
		t.Error("expected NewGRPCExporter to require TLS (or Insecure)")
	}
}

func TestHTTPExporterErrors(t *testing.T) {
	if _, err := NewHTTPExporter(ExporterConfig{}); err == nil {
		t.Error("empty endpoint should error")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	exp, err := NewHTTPExporter(ExporterConfig{Endpoint: srv.URL, Token: "x", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.ExportMetrics(context.Background(), metricsRequest()); err == nil {
		t.Error("a non-200 response should surface as an error")
	}
}

func TestHTTPExporterRefusesPlaintextBearerWithoutExplicitLoopbackMode(t *testing.T) {
	var requests atomic.Int32
	var bearerSeen atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") == "Bearer sentinel" {
			bearerSeen.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	exp, err := NewHTTPExporter(ExporterConfig{Endpoint: srv.URL, Token: "sentinel"})
	if err == nil {
		_ = exp.ExportMetrics(context.Background(), metricsRequest())
		t.Fatalf("HTTP exporter accepted plaintext without explicit loopback mode: requests=%d bearer=%v", requests.Load(), bearerSeen.Load())
	}
	if requests.Load() != 0 {
		t.Fatal("plaintext collector saw a request before endpoint rejection")
	}
}

func TestHTTPExporterEndpointAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint string
		insecure       bool
		allow          bool
	}{
		{"remote HTTPS", "https://collector.example:4318/v1/metrics", false, true},
		{"remote HTTP", "http://collector.example:4318", false, false},
		{"remote insecure HTTP", "http://collector.example:4318", true, false},
		{"explicit loopback HTTP", "http://127.0.0.1:4318", true, true},
		{"explicit IPv6 loopback HTTP", "http://[::1]:4318", true, true},
		{"implicit loopback HTTP", "http://localhost:4318", false, false},
		{"insecure HTTPS", "https://collector.example:4318", true, false},
		{"URL credentials", "https://user:pass@collector.example:4318", false, false},
		{"URL query", "https://collector.example:4318?token=x", false, false},
		{"URL fragment", "https://collector.example:4318#frag", false, false},
		{"invalid port", "https://collector.example:0", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewHTTPExporter(ExporterConfig{Endpoint: tc.endpoint, Insecure: tc.insecure})
			if (err == nil) != tc.allow {
				t.Fatalf("endpoint %q insecure=%v: err=%v, want allowed=%v", tc.endpoint, tc.insecure, err, tc.allow)
			}
		})
	}
}

func TestHTTPExporterDoesNotFollowDowngradeRedirect(t *testing.T) {
	var requests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	tlsConfig := secure.Client().Transport.(*http.Transport).TLSClientConfig
	exp, err := NewHTTPExporter(ExporterConfig{Endpoint: secure.URL, Token: "sentinel", TLS: tlsConfig})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.ExportMetrics(context.Background(), metricsRequest()); err == nil {
		t.Fatal("downgrade redirect was accepted as a successful export")
	}
	if requests.Load() != 0 {
		t.Fatal("plaintext redirect target received a request")
	}
}

// TestRoundTripHTTP exports a probectl Result as OTLP/HTTP through the receiver and
// asserts the tenant + canonical resource attributes survive.
func TestRoundTripHTTP(t *testing.T) {
	auth := NewTokenAuthenticator(map[string]string{"tok": "tenant-a"})
	type capture struct {
		tenant string
		req    *colmetricspb.ExportMetricsServiceRequest
	}
	ch := make(chan capture, 1)
	srv := httptest.NewServer(MetricsHTTPHandler(auth, SinkFunc(func(_ context.Context, tenant string, req *colmetricspb.ExportMetricsServiceRequest) error {
		ch <- capture{tenant, req}
		return nil
	}), 1<<20))
	defer srv.Close()

	exp, err := NewHTTPExporter(ExporterConfig{Endpoint: srv.URL, Token: "tok", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	r := &resultv1.Result{TenantId: "tenant-a", AgentId: "a1", CanaryType: "icmp", Success: true, DurationNano: 1234, Metrics: map[string]float64{"rtt.avg.ms": 9}}
	if err := exp.ExportMetrics(context.Background(), metricsRequest(resultResourceMetrics(r))); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-ch:
		if got.tenant != "tenant-a" {
			t.Errorf("tenant = %q, want tenant-a", got.tenant)
		}
		if len(got.req.GetResourceMetrics()) != 1 {
			t.Fatalf("resource metrics = %d, want 1", len(got.req.GetResourceMetrics()))
		}
		attrs := resourceAttrs(got.req.GetResourceMetrics()[0])
		if attrs["probectl.tenant.id"] != "tenant-a" || attrs["probectl.canary.type"] != "icmp" {
			t.Errorf("round-trip attrs = %v", attrs)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the receiver sink")
	}
}

// TestRoundTripGRPC exports over OTLP/gRPC (bufconn) through the authenticating,
// tenant-scoping receiver.
func TestRoundTripGRPC(t *testing.T) {
	auth := NewTokenAuthenticator(map[string]string{"tok": "tenant-a"})
	ch := make(chan string, 1)
	lis := newBufconnReceiver(t, auth, SinkFunc(func(_ context.Context, tenant string, _ *colmetricspb.ExportMetricsServiceRequest) error {
		ch <- tenant
		return nil
	}))

	exp, err := NewGRPCExporter(ExporterConfig{Endpoint: "passthrough:///bufnet", Token: "tok", Insecure: true},
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()

	if err := exp.ExportMetrics(context.Background(), metricsRequest(resultResourceMetrics(&resultv1.Result{TenantId: "tenant-a"}))); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ch:
		if got != "tenant-a" {
			t.Errorf("tenant = %q, want tenant-a", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the receiver sink")
	}
}
