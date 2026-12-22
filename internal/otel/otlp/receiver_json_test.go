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
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

// The three requests are written as OpenTelemetry's JavaScript exporters write
// them: hexadecimal IDs, numbers for enums, and times as text.
const (
	jsonTraces = `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"shop"}}],"droppedAttributesCount":0},
		"scopeSpans":[{"scope":{"name":"web"},"spans":[{"traceId":"5B8EFFF798038103D269B633813FC60C","spanId":"eee19b7ec3c1b174","parentSpanId":"eee19b7ec3c1b173",
		"name":"GET /cart","kind":3,"startTimeUnixNano":"1544712660000000000","endTimeUnixNano":1544712661000000000,"attributes":[],
		"links":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708"}],"status":{"code":2},"aFieldFromTheFuture":{"x":[1]}}]}]}]}`
	jsonLogs = `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"1544712660300000000","severityNumber":17,"severityText":"ERROR",
		"body":{"stringValue":"card declined"},"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174"}]}]}]}`
	jsonMetrics = `{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"cart.time","unit":"ms","histogram":{"aggregationTemporality":2,"dataPoints":[
		{"timeUnixNano":"1544712660300000000","count":"2","sum":3,"bucketCounts":["1","1"],"explicitBounds":[1],
		"exemplars":[{"timeUnixNano":"1544712660300000000","asDouble":2,"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174"}]}]}},
		{"name":"carts","gauge":{"dataPoints":[{"asInt":"3","exemplars":[{"asInt":"3","traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174"}]}]}}]}]}]}`
)

// jsonReceivers serves the three HTTP receivers for one token of tenant-a and
// keeps the last request that reached a sink.
func jsonReceivers(maxBytes int64) (map[string]http.Handler, *proto.Message) {
	auth := NewTokenAuthenticator(map[string]string{"tok": "tenant-a"})
	var last proto.Message
	return map[string]http.Handler{
		"traces": TracesHTTPHandler(auth, TraceSinkFunc(func(_ context.Context, _ string, req *coltracepb.ExportTraceServiceRequest) error {
			last = req
			return nil
		}), maxBytes),
		"logs": LogsHTTPHandler(auth, LogSinkFunc(func(_ context.Context, _ string, req *collogspb.ExportLogsServiceRequest) error {
			last = req
			return nil
		}), maxBytes),
		"metrics": MetricsHTTPHandler(auth, SinkFunc(func(_ context.Context, _ string, req *colmetricspb.ExportMetricsServiceRequest) error {
			last = req
			return nil
		}), maxBytes),
	}, &last
}

func postJSON(h http.Handler, token, body string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHTTPReceiverAcceptsJSON(t *testing.T) {
	const trace, span = "5b8efff798038103d269b633813fc60c", "eee19b7ec3c1b174"
	receivers, last := jsonReceivers(1 << 20)
	var zipped bytes.Buffer
	gz := gzip.NewWriter(&zipped)
	_, _ = gz.Write([]byte(jsonTraces))
	_ = gz.Close()
	for _, tc := range []struct {
		name, signal, body string
		header, want       []string
	}{
		{"traces", "traces", jsonTraces, nil, []string{trace, span, "eee19b7ec3c1b173", "0102030405060708090a0b0c0d0e0f10", "0102030405060708"}},
		{"compressed traces", "traces", zipped.String(), []string{"Content-Encoding", "gzip"}, []string{trace, span, "eee19b7ec3c1b173", "0102030405060708090a0b0c0d0e0f10", "0102030405060708"}},
		{"logs", "logs", jsonLogs, nil, []string{trace, span}},
		{"metrics", "metrics", jsonMetrics, nil, []string{trace, span, trace, span}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*last = nil
			w := postJSON(receivers[tc.signal], "tok", tc.body, tc.header...)
			if w.Code != http.StatusOK || w.Body.String() != "{}" || w.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("answer = %d %q %q, want 200 {} as JSON", w.Code, w.Body, w.Header().Get("Content-Type"))
			}
			if *last == nil {
				t.Fatal("the push reached no sink")
			}
			var got []string
			for _, id := range telemetryIDs(*last) {
				got = append(got, hex.EncodeToString(*id))
			}
			if strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Fatalf("IDs = %v, want %v", got, tc.want)
			}
		})
	}

	// The same span sent as protobuf is the same request.
	if w := postJSON(receivers["traces"], "tok", jsonTraces); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	fromJSON := proto.Clone(*last)
	raw, err := proto.Marshal(fromJSON)
	if err != nil {
		t.Fatal(err)
	}
	if w := postJSON(receivers["traces"], "tok", string(raw), "Content-Type", "application/x-protobuf"); w.Code != http.StatusOK ||
		w.Header().Get("Content-Type") != "application/x-protobuf" || !proto.Equal(fromJSON, *last) {
		t.Fatalf("the protobuf push was answered %d and differs from the JSON one", w.Code)
	}
}

// JSON is one more way to write a push, not a way around a check.
func TestHTTPReceiverRefusesJSONLikeProtobuf(t *testing.T) {
	foreign := func(body string) string {
		tenant := `{"resource":{"attributes":[{"key":"probectl.tenant.id","value":{"stringValue":"tenant-b"}}]},"scope`
		return strings.Replace(strings.Replace(body, `{"scope`, tenant, 1), `[{"key":"service.name","value":{"stringValue":"shop"}}]`,
			`[{"key":"probectl.tenant.id","value":{"stringValue":"tenant-b"}}]`, 1)
	}
	for _, tc := range []struct {
		name, signal, token, body string
		maxBytes                  int64
		want                      int
	}{
		{"another tenant's traces", "traces", "tok", foreign(jsonTraces), 1 << 20, http.StatusForbidden},
		{"another tenant's logs", "logs", "tok", foreign(jsonLogs), 1 << 20, http.StatusForbidden},
		{"another tenant's metrics", "metrics", "tok", foreign(jsonMetrics), 1 << 20, http.StatusForbidden},
		{"no valid token", "traces", "stolen", jsonTraces, 1 << 20, http.StatusUnauthorized},
		{"too large", "traces", "tok", jsonTraces, 64, http.StatusRequestEntityTooLarge},
		{"not JSON", "traces", "tok", "resourceSpans", 1 << 20, http.StatusBadRequest},
		{"an ID in base64", "traces", "tok", strings.Replace(jsonTraces, "5B8EFFF798038103D269B633813FC60C", "W47/95gDgQPSabYzgT/GDA==", 1), 1 << 20, http.StatusBadRequest},
		{"an ID that is no number", "logs", "tok", strings.Replace(jsonLogs, "eee19b7ec3c1b174", "not-a-span-id!!!", 1), 1 << 20, http.StatusBadRequest},
		{"a summary point", "metrics", "tok", `{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"x","summary":{"dataPoints":[{"count":"1"}]}}]}]}]}`, 1 << 20, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receivers, last := jsonReceivers(tc.maxBytes)
			if w := postJSON(receivers[tc.signal], tc.token, tc.body); w.Code != tc.want {
				t.Fatalf("answer = %d %q, want %d", w.Code, w.Body, tc.want)
			}
			if *last != nil {
				t.Fatal("a refused push reached a sink")
			}
		})
	}
}

// FuzzOTLPJSON: whatever a sender with a token writes, reading it never panics,
// and what is accepted keeps the authenticated tenant.
func FuzzOTLPJSON(f *testing.F) {
	for _, seed := range []string{jsonTraces, jsonLogs, jsonMetrics, `{"resourceSpans":[null]}`, `{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"zz"}]}]}]}`} {
		f.Add(seed)
	}
	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request.Header.Set("Content-Type", "application/json")
	f.Fuzz(func(t *testing.T, body string) {
		traces, logs, metrics := &coltracepb.ExportTraceServiceRequest{}, &collogspb.ExportLogsServiceRequest{}, &colmetricspb.ExportMetricsServiceRequest{}
		if unmarshalOTLP(request, []byte(body), traces) == nil && scopeTracesToTenant(traces, "tenant-a") == nil {
			for _, resource := range traces.GetResourceSpans() {
				if tenant, err := resourceTenantStrict(resource.GetResource()); err != nil || tenant != "tenant-a" {
					t.Fatalf("a span resource belongs to %q (%v)", tenant, err)
				}
			}
		}
		if unmarshalOTLP(request, []byte(body), logs) == nil {
			_ = scopeLogsToTenant(logs, "tenant-a")
		}
		if unmarshalOTLP(request, []byte(body), metrics) == nil && scopeToTenant(metrics, "tenant-a") == nil {
			_ = validateMetricPointTypes(metrics)
		}
	})
}
