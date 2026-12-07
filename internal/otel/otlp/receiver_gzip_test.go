// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otlp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"

	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/httpbody"
)

// ARCH-005: the OTel Collector's otlphttp exporter gzips by default. The
// receiver must transparently decompress a Content-Encoding: gzip body instead
// of rejecting it as an invalid payload.
func TestHTTPReceiverAcceptsGzip(t *testing.T) {
	auth := NewTokenAuthenticator(map[string]string{"tok": "tenant-a"})
	var got int
	h := MetricsHTTPHandler(auth, SinkFunc(func(_ context.Context, _ string, _ *colmetricspb.ExportMetricsServiceRequest) error {
		got++
		return nil
	}), 1<<20)
	srv := httptest.NewServer(h)
	defer srv.Close()

	raw, _ := proto.Marshal(metricsRequest(resultResourceMetrics(&resultv1.Result{TenantId: "tenant-a"})))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(raw)
	_ = gz.Close()

	r, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader(buf.Bytes()))
	r.Header.Set("Authorization", "Bearer tok")
	r.Header.Set("Content-Type", "application/x-protobuf")
	r.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("gzipped OTLP push: status = %d, want 200 (gzip not decompressed)", resp.StatusCode)
	}
	if got != 1 {
		t.Fatalf("sink consumed %d requests, want 1", got)
	}
}

func TestReadOTLPBodyRejectsOversizedGzipOutput(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte(strings.Repeat("x", 33)))
	_ = gz.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/otlp/metrics", bytes.NewReader(buf.Bytes()))
	req.Header.Set("Content-Encoding", "gzip")
	if _, err := readOTLPBody(httptest.NewRecorder(), req, 32); !errors.Is(err, httpbody.ErrTooLarge) {
		t.Fatalf("oversized gzip output must fail closed with ErrTooLarge, got %v", err)
	}
}

func TestHTTPReceiverReportsOversizedBody(t *testing.T) {
	auth := NewTokenAuthenticator(map[string]string{"tok": "tenant-a"})
	handlers := map[string]http.Handler{
		"metrics": MetricsHTTPHandler(auth, SinkFunc(func(context.Context, string, *colmetricspb.ExportMetricsServiceRequest) error { return nil }), 32),
		"traces":  TracesHTTPHandler(auth, TraceSinkFunc(func(context.Context, string, *coltracepb.ExportTraceServiceRequest) error { return nil }), 32),
		"logs":    LogsHTTPHandler(auth, LogSinkFunc(func(context.Context, string, *collogspb.ExportLogsServiceRequest) error { return nil }), 32),
	}
	plain := []byte(strings.Repeat("x", 33))
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	for name, handler := range handlers {
		for _, tc := range []struct {
			name     string
			body     []byte
			encoding string
		}{
			{name: "plain", body: plain},
			{name: "gzip", body: compressed.Bytes(), encoding: "gzip"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/v1/"+name, bytes.NewReader(tc.body))
				req.Header.Set("Authorization", "Bearer tok")
				if tc.encoding != "" {
					req.Header.Set("Content-Encoding", tc.encoding)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusRequestEntityTooLarge {
					t.Fatalf("oversized %s body: status = %d, want 413", tc.name, rec.Code)
				}
			})
		}
	}
}
