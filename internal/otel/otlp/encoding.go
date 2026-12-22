// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otlp

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"net/http"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// OTLP/HTTP has two encodings of the same messages, and a sender says which one
// it used in Content-Type: binary protobuf, or the JSON that OpenTelemetry's
// JavaScript exporters send unless told otherwise. The answer uses the same one.
const jsonMediaType = "application/json"

func sentAsJSON(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mediaType == jsonMediaType
}

func unmarshalOTLP(r *http.Request, body []byte, req proto.Message) error {
	if !sentAsJSON(r) {
		return proto.Unmarshal(body, req)
	}
	// The specification has a receiver ignore fields it does not know.
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, req); err != nil {
		return err
	}
	return restoreHexIDs(req)
}

func writeOTLPResponse(w http.ResponseWriter, r *http.Request, resp proto.Message) {
	contentType, marshal := "application/x-protobuf", proto.Marshal
	if sentAsJSON(r) {
		contentType, marshal = jsonMediaType, protojson.Marshal
	}
	raw, _ := marshal(resp)
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(raw)
}

// restoreHexIDs puts back the trace and span IDs of a request read from JSON.
// OTLP writes them in hexadecimal, where protobuf's own JSON mapping has base64.
// Every hexadecimal digit is a base64 digit too, so the decoder took the text
// for base64: encoding its answer again gives the text the sender wrote.
func restoreHexIDs(req proto.Message) error {
	for _, id := range telemetryIDs(req) {
		raw, err := hex.DecodeString(base64.StdEncoding.EncodeToString(*id))
		if err != nil {
			return fmt.Errorf("otlp: a trace or span ID is not hexadecimal: %w", err)
		}
		*id = raw
	}
	return nil
}

// telemetryIDs lists every trace and span ID that a request holds.
func telemetryIDs(req proto.Message) (ids []*[]byte) {
	switch req := req.(type) {
	case *coltracepb.ExportTraceServiceRequest:
		for _, resource := range req.GetResourceSpans() {
			for _, scope := range resource.GetScopeSpans() {
				for _, span := range scope.GetSpans() {
					ids = append(ids, &span.TraceId, &span.SpanId, &span.ParentSpanId)
					for _, link := range span.GetLinks() {
						ids = append(ids, &link.TraceId, &link.SpanId)
					}
				}
			}
		}
	case *collogspb.ExportLogsServiceRequest:
		for _, resource := range req.GetResourceLogs() {
			for _, scope := range resource.GetScopeLogs() {
				for _, record := range scope.GetLogRecords() {
					ids = append(ids, &record.TraceId, &record.SpanId)
				}
			}
		}
	case *colmetricspb.ExportMetricsServiceRequest:
		for _, resource := range req.GetResourceMetrics() {
			for _, scope := range resource.GetScopeMetrics() {
				for _, metric := range scope.GetMetrics() {
					for _, exemplar := range metricExemplars(metric) {
						ids = append(ids, &exemplar.TraceId, &exemplar.SpanId)
					}
				}
			}
		}
	}
	return ids
}

// metricExemplars lists the example measurements of the point types that the
// receiver takes (validateMetricPointTypes refuses a request with another one).
func metricExemplars(metric *metricspb.Metric) (exemplars []*metricspb.Exemplar) {
	for _, points := range [][]*metricspb.NumberDataPoint{metric.GetGauge().GetDataPoints(), metric.GetSum().GetDataPoints()} {
		for _, point := range points {
			exemplars = append(exemplars, point.GetExemplars()...)
		}
	}
	for _, point := range metric.GetHistogram().GetDataPoints() {
		exemplars = append(exemplars, point.GetExemplars()...)
	}
	return exemplars
}
