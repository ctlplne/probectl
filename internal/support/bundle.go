// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package support

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/version"
)

// maxFileBytes bounds any single bundle file (the topology summary / metrics
// are small; this caps an accidental blow-up). The whole bundle is gzip'd.
const maxFileBytes = 4 << 20 // 4 MiB per file

// TopologySummary is the authenticated tenant's ANONYMIZED shape — counts only,
// never tenant identifiers or telemetry.
type TopologySummary struct {
	Tenants         int            `json:"tenants"`
	Agents          int            `json:"agents"`
	Region          string         `json:"region,omitempty"`
	IsolationModels map[string]int `json:"isolation_models,omitempty"`
	Partial         bool           `json:"partial,omitempty"`
	// Errors contains only allowlisted operational error classes. Collectors
	// must never place a dependency's free-form error text in this bundle field.
	Errors []string `json:"errors,omitempty"`
}

// Runtime is the process's runtime snapshot.
type Runtime struct {
	GoVersion    string `json:"go_version"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Goroutines   int    `json:"goroutines"`
	MemAllocByte uint64 `json:"mem_alloc_bytes"`
	NumGC        uint32 `json:"num_gc"`
	UptimeSec    int64  `json:"uptime_seconds"`
}

// DeviceCollectionReceipt is an anonymized readiness receipt. The refs are
// bundle-local ordinal labels; raw tenant, agent, and target identifiers never
// leave the control plane in a support bundle.
type DeviceCollectionReceipt struct {
	AgentRef    string     `json:"agent_ref"`
	TargetRef   string     `json:"target_ref"`
	Protocol    string     `json:"protocol"`
	LastAttempt *time.Time `json:"last_attempt_at"`
	LastSuccess *time.Time `json:"last_success_at"`
	State       string     `json:"state"`
	Reason      string     `json:"reason"`
	RowCount    int        `json:"row_count"`
	NextAction  string     `json:"next_action"`
}

// DeviceCollectionSummary carries bounded, anonymized readiness detail.
type DeviceCollectionSummary struct {
	ContractVersion   string                    `json:"contract_version"`
	CollectionRunning bool                      `json:"collection_running"`
	Receipts          []DeviceCollectionReceipt `json:"receipts"`
	Truncated         bool                      `json:"truncated"`
	Error             string                    `json:"error,omitempty"`
}

// FlowQualityReceipt is an anonymized flow-ingest readiness receipt. Agent
// and exporter refs are bundle-local ordinals; no address leaves the control
// plane in a support bundle.
type FlowQualityReceipt struct {
	AgentRef            string `json:"agent_ref"`
	ExporterRef         string `json:"exporter_ref"`
	Protocol            string `json:"protocol"`
	State               string `json:"state"`
	Reason              string `json:"reason"`
	PacketsReceived     uint64 `json:"packets_received"`
	RecordsDecoded      uint64 `json:"records_decoded"`
	DecodeErrorPackets  uint64 `json:"decode_error_packets"`
	TemplateMisses      uint64 `json:"template_misses"`
	QueueDroppedRecords uint64 `json:"queue_dropped_records"`
	EmitDroppedRecords  uint64 `json:"emit_dropped_records"`
	TemplateState       string `json:"template_state"`
	SamplingState       string `json:"sampling_state"`
	NextAction          string `json:"next_action"`
}

// FlowQualitySummary carries bounded, ordinal-only ingest readiness detail.
type FlowQualitySummary struct {
	ContractVersion string               `json:"contract_version"`
	IngestRunning   bool                 `json:"ingest_running"`
	Receipts        []FlowQualityReceipt `json:"receipts"`
	Truncated       bool                 `json:"truncated"`
	Error           string               `json:"error,omitempty"`
}

// L7CaptureAgent is one agent's anonymized L7 capture posture (D-43). The
// agent ref is a bundle-local ordinal; the scope entries, consent tenant and
// agent id stay out of the bundle (only the scope size travels).
type L7CaptureAgent struct {
	AgentRef        string `json:"agent_ref"`
	State           string `json:"state"`
	Consented       bool   `json:"consented"`
	ConsentMismatch bool   `json:"consent_mismatch,omitempty"`
	RedactionMode   string `json:"redaction_mode"`
	EffectiveMode   string `json:"effective_mode,omitempty"`
	RedactionFloor  string `json:"redaction_floor,omitempty"`
	Active          bool   `json:"active"`
	ScopeEntries    int    `json:"scope_entries"`
}

// L7CaptureSummary is the L7 data-minimization posture of the bundle's tenant
// (D-43): its effective redaction floor, the ingest strip's counters by kind,
// and each agent's anonymized capture posture. It never carries L7 call
// content — no method, route, status or payload byte of any captured call.
type L7CaptureSummary struct {
	ContractVersion   string            `json:"contract_version"`
	DeploymentProfile string            `json:"deployment_profile"`
	RedactionFloor    string            `json:"redaction_floor"`
	IngestStrips      map[string]uint64 `json:"ingest_strips"`
	Agents            []L7CaptureAgent  `json:"agents"`
	Truncated         bool              `json:"truncated"`
	Error             string            `json:"error,omitempty"`
}

// L7CaptureContractVersion versions the l7-capture.json section.
const L7CaptureContractVersion = "probectl.l7-capture-posture/v1"

// Sources is everything a bundle includes. All fields are SAFE by
// construction (redacted/anonymized/operational). RedactValues are
// known-sensitive strings (e.g. the envelope key, tokens, DSN passwords) that
// are scrubbed from the assembled bytes as defense in depth.
type Sources struct {
	Version          version.Info
	ConfigRedacted   map[string]any
	Health           Health
	SelfMetrics      map[string]float64
	Topology         TopologySummary
	DeviceCollection DeviceCollectionSummary
	FlowQuality      FlowQualitySummary
	L7Capture        L7CaptureSummary
	Runtime          Runtime
	Notes            []string
	RedactValues     []string
}

// Manifest indexes the bundle.
type Manifest struct {
	FormatVersion int       `json:"format_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	Version       string    `json:"probectl_version"`
	Files         []string  `json:"files"`
	Notes         []string  `json:"notes"`
}

// CollectRuntime snapshots the current process runtime.
func CollectRuntime(startedAt time.Time) Runtime {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return Runtime{
		GoVersion:    runtime.Version(),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Goroutines:   runtime.NumGoroutine(),
		MemAllocByte: ms.Alloc,
		NumGC:        ms.NumGC,
		UptimeSec:    int64(time.Since(startedAt).Seconds()),
	}
}

// Generate writes a gzip'd tar support bundle to w and returns its manifest.
// Every file is JSON; every file is scrubbed of the caller's known-sensitive
// values before it is written (the no-secrets guarantee). Returns an error
// only on a write failure — the inputs are already safe.
func Generate(w io.Writer, src Sources) (Manifest, error) {
	now := time.Now().UTC()
	man := Manifest{
		FormatVersion: 1,
		GeneratedAt:   now,
		Version:       src.Version.Version,
		Notes: append([]string{
			"This bundle is SECRET-STRIPPED: config is an allowlist with passwords/keys/tokens removed; no raw tenant, agent, target, exporter, telemetry, or PII identifiers are included. Device and flow readiness receipts use bundle-local ordinal references.",
		}, src.Notes...),
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)

	scrub := scrubber(src.RedactValues)
	files := []struct {
		name string
		data any
	}{
		{"version.json", src.Version},
		{"config-redacted.json", src.ConfigRedacted},
		{"health.json", src.Health},
		{"self-metrics.json", src.SelfMetrics},
		{"topology-summary.json", src.Topology},
		{"device-collection.json", src.DeviceCollection},
		{"flow-ingest-quality.json", src.FlowQuality},
		{"l7-capture.json", src.L7Capture},
		{"runtime.json", src.Runtime},
	}
	for _, f := range files {
		raw, err := json.MarshalIndent(f.data, "", "  ")
		if err != nil {
			return man, fmt.Errorf("support: marshal %s: %w", f.name, err)
		}
		raw = scrub(raw)
		if len(raw) > maxFileBytes {
			// A byte slice of a serialized object is not necessarily JSON.
			// Keep the archive machine-readable and make lost diagnostics explicit.
			raw = []byte(`{"truncated":true,"error":"support bundle file exceeds 4 MiB limit"}`)
			man.Notes = append(man.Notes, f.name+" omitted after exceeding the 4 MiB file limit")
		}
		if err := writeTar(tw, f.name, raw, now); err != nil {
			return man, err
		}
		man.Files = append(man.Files, f.name)
	}

	// The manifest goes last so it can list every file.
	man.Files = append(man.Files, "manifest.json")
	mraw, _ := json.MarshalIndent(man, "", "  ")
	if err := writeTar(tw, "manifest.json", scrub(mraw), now); err != nil {
		return man, err
	}

	if err := tw.Close(); err != nil {
		return man, err
	}
	if err := gz.Close(); err != nil {
		return man, err
	}
	return man, nil
}

// scrubber returns a function that replaces every non-trivial known-sensitive
// value with a redaction marker. Short/empty values are skipped (they would
// over-match common tokens like "" or "0").
func scrubber(values []string) func([]byte) []byte {
	var secrets []string
	for _, v := range values {
		if len(v) >= 6 { // avoid scrubbing trivial strings
			// Files have already been JSON-encoded. Match the encoded form so
			// quotes, control bytes and HTML-escaped characters are scrubbed too.
			encoded, err := json.Marshal(v)
			if err == nil {
				secrets = append(secrets, string(encoded[1:len(encoded)-1]))
			}
		}
	}
	if len(secrets) == 0 {
		return func(b []byte) []byte { return b }
	}
	return func(b []byte) []byte {
		s := string(b)
		for _, sec := range secrets {
			if strings.Contains(s, sec) {
				s = strings.ReplaceAll(s, sec, "***REDACTED***")
			}
		}
		return []byte(s)
	}
}

func writeTar(tw *tar.Writer, name string, data []byte, modTime time.Time) error {
	hdr := &tar.Header{
		Name:    name,
		Mode:    0o600,
		Size:    int64(len(data)),
		ModTime: modTime,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// ReadBundle untars a bundle (tests / tooling): name -> bytes.
func ReadBundle(r io.Reader) (map[string][]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	out := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, tr); err != nil { //nolint:gosec // bounded by maxFileBytes at write time
			return nil, err
		}
		out[hdr.Name] = buf.Bytes()
	}
	return out, nil
}
