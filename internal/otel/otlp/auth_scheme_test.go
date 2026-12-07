// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otlp

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
)

func TestOTLPAuthorizationRequiresBearerScheme(t *testing.T) {
	auth := NewTokenAuthenticator(map[string]string{"tok": "tenant-a"})
	var accepted int
	h := MetricsHTTPHandler(auth, SinkFunc(func(_ context.Context, _ string, _ *colmetricspb.ExportMetricsServiceRequest) error {
		accepted++
		return nil
	}), 1<<20)
	body, err := proto.Marshal(metricsRequest(resultResourceMetrics(&resultv1.Result{TenantId: "tenant-a"})))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		header string
		code   int
	}{
		{"tok", http.StatusUnauthorized},
		{"Basic tok", http.StatusUnauthorized},
		{"Bearer", http.StatusUnauthorized},
		{"Bearer tok extra", http.StatusUnauthorized},
		{"Bearer tok", http.StatusOK},
		{"bearer tok", http.StatusOK},
	} {
		t.Run(tc.header, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/metrics", bytes.NewReader(body))
			req.Header.Set("Authorization", tc.header)
			req.Header.Set("Content-Type", "application/x-protobuf")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.code {
				t.Fatalf("Authorization %q: status=%d, want %d", tc.header, rec.Code, tc.code)
			}
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", tc.header))
			got := bearerFromMetadata(ctx)
			if tc.code == http.StatusUnauthorized && got != "" || tc.code == http.StatusOK && got != "tok" {
				t.Fatalf("gRPC metadata Authorization %q yielded token %q", tc.header, got)
			}
		})
	}
	if accepted != 2 {
		t.Fatalf("accepted %d requests, want only the two scheme-bearing cases", accepted)
	}
}
