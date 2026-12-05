// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/l7redact"
)

// TLS-plaintext capture policy (U-003, C13; path map in
// the agent security whitepaper). Live sslsniff capture is
// PII-class — it reads application plaintext on customer hosts — so it is:
//
//  1. OFF by default: l7_capture_enabled must be set true;
//  2. consent-gated per tenant: l7_capture_consent_tenant must equal the
//     agent's bound tenant exactly (the agent is tenant-bound at
//     registration, so consent is an explicit per-tenant statement in the
//     deployment config — absent or mismatched, capture stays off);
//  3. redacted at the user-space boundary: between the ring-buffer read and
//     ANY retention/parsing, payload bodies are zeroed in place and only
//     protocol metadata survives (configurable; "full" requires the same
//     consent gate and exists for consented debugging).
//
// The FixtureL7Source (recorded replay for CI/demos) is not live capture
// and is exempt. The L4 flow plane (no payloads) is unaffected.

// Redaction modes for the capture boundary. The names and their strictness
// order are owned by internal/l7redact, the package the control-plane ingest
// strip shares with this agent (D-43), so the two layers never disagree.
const (
	// RedactMetadata (the default whenever capture is consented, on every
	// profile — D-43 refinement 2) is the strictest mode that still yields
	// parsed calls: the request line and the framing headers survive in the
	// agent's parse window, every other header VALUE and the whole body are
	// zeroed, and the emitted call is minimized by l7redact.Minimize — method,
	// templated route (no query, identifier segments as {id}), status,
	// latency, byte counts, protocol and the 5-tuple, nothing else.
	RedactMetadata = l7redact.ModeMetadata
	// RedactHeaders keeps protocol metadata: for HTTP-framed chunks everything
	// through the header terminator survives and the body is zeroed in place;
	// for non-HTTP chunks only the protocol-detection window (first
	// redactKeepPrefix bytes) survives. Credential and identity header values
	// are still zeroed. An explicit opt-in: the tenant's redaction floor must
	// allow it (the core tenant setting PUT /v1/ebpf/l7-capture-policy).
	RedactHeaders = l7redact.ModeHeaders
	// RedactLengthOnly captures NO payload bytes: the kernel window is 0, so
	// only chunk metadata (direction, true size, connection key) transits the
	// ring — traffic shape without any plaintext. Parsed L7 calls are
	// unavailable in this mode (there is nothing to parse), by design.
	RedactLengthOnly = l7redact.ModeLength
	// RedactFull disables payload redaction (consented debugging only —
	// still behind the same enable+consent+scope gates, refused under the
	// regulated profile, and only when the tenant's floor is full).
	RedactFull = l7redact.ModeFull
)

// Kernel capture-window bounds (EBPF-002): the window is how many plaintext
// bytes per chunk may transit the kernel ring AT ALL — body bytes past it
// never leave kernel space. The BPF map is zero-initialized (window 0 =
// length-only), so an unprogrammed policy fails closed.
const (
	// defaultKernelWindow covers a request line + typical headers + every
	// protocol-detection signature under "headers" redaction.
	defaultKernelWindow = 1024
	// minKernelWindow keeps protocol detection viable (HTTP/2 preface is 24
	// bytes; DNS/Kafka identifiers sit early; redactKeepPrefix is 128).
	minKernelWindow = 128
	// maxKernelWindow is MAX_DATA-1 in bpf/sslsniff.bpf.c.
	maxKernelWindow = 4095
)

// kernelWindowFor maps the consented redaction mode to the kernel capture
// window programmed into capture_cfg.
func kernelWindowFor(mode string, configured int) uint32 {
	switch mode {
	case RedactLengthOnly:
		return 0
	case RedactFull:
		return maxKernelWindow
	default: // RedactHeaders, RedactMetadata: the request line + headers frame the parse
		if configured == 0 {
			return defaultKernelWindow
		}
		return uint32(configured)
	}
}

// redactKeepPrefix is the survival window for non-HTTP-framed chunks: enough
// for protocol detection and early metadata (HTTP/2 preface is 24 bytes; DNS
// and Kafka carry their identifiers early), nowhere near a request body.
const redactKeepPrefix = 128

var (
	headerTerminator = []byte("\r\n\r\n")
	// http2Preface contains an EARLY header terminator; keep the whole
	// 24-byte preface so protocol detection still routes the stream (the
	// HPACK frames after it are zeroed — http2/grpc call extraction under
	// "headers" redaction is a documented limitation).
	http2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	// sensitiveHeaders are exact credential-bearing HTTP/1.x headers whose
	// VALUES are zeroed even inside the kept (metadata) region under
	// "headers" redaction — so bearer tokens, session cookies, and
	// basic-auth blobs never reach the control plane just because they
	// precede the body terminator (EBPF-006). The header NAME survives (a
	// protocol/metadata signal); only the value bytes after the ':' are
	// zeroed, preserving line framing so detection and Content-Length
	// accounting stay parseable. Operators who need header SECRECY (not just
	// body secrecy) pick the "length" mode — see docs/ebpf-l7-capture.md.
	sensitiveHeadersExact = [][]byte{
		[]byte("authorization"),
		[]byte("proxy-authorization"),
		[]byte("cookie"),
		[]byte("set-cookie"),
	}
	// sensitiveHeaderFragments catches common non-standard secret header
	// families without requiring operators to pre-declare every vendor
	// spelling (EBPF-003): X-API-Key, Api-Key, X-Auth-Token,
	// X-Amz-Security-Token, X-Client-Secret, etc.
	sensitiveHeaderFragments = [][]byte{
		[]byte("api-key"),
		[]byte("apikey"),
		[]byte("token"),
		[]byte("secret"),
		[]byte("credential"),
		[]byte("x-amz-"),
	}
	// identityHeaderFragments catches non-secret but person-identifying header
	// families. These values are PII even when they are not credentials:
	// X-User-ID, X-Email, X-Subject, X-Employee-ID, X-Account-ID,
	// X-Customer-ID, X-Session-User, X-Person, and similar custom spellings.
	identityHeaderFragments = [][]byte{
		[]byte("user"),
		[]byte("email"),
		[]byte("subject"),
		[]byte("employee"),
		[]byte("account"),
		[]byte("customer"),
		[]byte("session"),
		[]byte("person"),
	}
)

type headerValuePolicy struct {
	identityFragments []string
	hashAllValues     bool
	// metadataOnly (RedactMetadata) zeroes EVERY header value except the
	// framing headers the HTTP/1 parser needs to find the end of a message.
	metadataOnly bool
}

// framingHeaders are the only header values that survive metadata redaction:
// without them the in-memory parse cannot frame a message (ING-22). They are
// lengths and codings, never application data, and they never leave the agent
// either — the emitted call carries no header at all.
var framingHeaders = [][]byte{
	[]byte("content-length"),
	[]byte("transfer-encoding"),
}

// asciiToLower lowercases an ASCII byte for case-insensitive header-name
// matching without allocating.
func asciiToLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// headerNameEquals reports whether name equals want (case-insensitive).
func headerNameEquals(name, want []byte) bool {
	if len(name) != len(want) {
		return false
	}
	for i := 0; i < len(want); i++ {
		if asciiToLower(name[i]) != want[i] {
			return false
		}
	}
	return true
}

// headerNameContains reports whether name contains needle (case-insensitive).
func headerNameContains(name, needle []byte) bool {
	if len(needle) == 0 || len(name) < len(needle) {
		return false
	}
	for start := 0; start <= len(name)-len(needle); start++ {
		matched := true
		for i := 0; i < len(needle); i++ {
			if asciiToLower(name[start+i]) != needle[i] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// headerValueAction returns the byte offset and action for a header value that
// must not survive verbatim in headers mode.
func headerValueAction(line []byte, policy headerValuePolicy) (int, headerValueRedaction, bool) {
	colon := bytes.IndexByte(line, ':')
	if colon <= 0 {
		return 0, headerValueKeep, false
	}
	name := line[:colon]
	if policy.metadataOnly {
		for _, h := range framingHeaders {
			if headerNameEquals(bytes.TrimSpace(name), h) {
				return 0, headerValueKeep, false
			}
		}
		return colon + 1, headerValueZero, true
	}
	for _, h := range sensitiveHeadersExact {
		if headerNameEquals(name, h) {
			return colon + 1, headerValueZero, true
		}
	}
	for _, frag := range sensitiveHeaderFragments {
		if headerNameContains(name, frag) {
			return colon + 1, headerValueZero, true
		}
	}
	for _, frag := range identityHeaderFragments {
		if headerNameContains(name, frag) {
			return colon + 1, headerValueZero, true
		}
	}
	for _, frag := range policy.identityFragments {
		if headerNameContains(name, []byte(frag)) {
			return colon + 1, headerValueZero, true
		}
	}
	if policy.hashAllValues {
		return colon + 1, headerValueHash, true
	}
	return 0, headerValueKeep, false
}

type headerValueRedaction int

const (
	headerValueKeep headerValueRedaction = iota
	headerValueZero
	headerValueHash
)

// redactHeaderValues rewrites protected header VALUE bytes within region (the
// kept header bytes), in place. Header names and CRLF line framing are
// preserved. Runs in "headers" and "metadata" modes.
func redactHeaderValues(region []byte, policy headerValuePolicy) {
	start := 0
	for start < len(region) {
		eol := bytes.Index(region[start:], []byte("\r\n"))
		var line []byte
		var next int
		if eol < 0 {
			line = region[start:]
			next = len(region)
		} else {
			line = region[start : start+eol]
			next = start + eol + 2
		}
		if valueStart, action, ok := headerValueAction(line, policy); ok {
			redactHeaderValueBytes(line[valueStart:], action)
		}
		start = next
	}
}

// redactRequestTargetQuery zeroes the query-string bytes of an HTTP/1 request
// target in place, within the kept (metadata) header region. The request line
// is "METHOD TARGET HTTP/VERSION"; TARGET can carry query-parameter secrets
// (?token=, ?api_key=, ?sig=) that would otherwise survive in the retained
// metadata region just because they precede the body (ING-16, the request-line
// companion to redactHeaderValues). The path up to '?', the '?' marker, and the
// line framing survive so topology/RED attribution and the HTTP/1 parse stay
// intact; everything after the first '?' in TARGET is zeroed. A line that is
// not a well-formed HTTP/1 request line (status lines, non-HTTP detection
// windows) is left untouched. Runs in "headers" and "metadata" modes.
func redactRequestTargetQuery(region []byte) {
	line := region
	if eol := bytes.Index(region, []byte("\r\n")); eol >= 0 {
		line = region[:eol]
	}
	sp1 := bytes.IndexByte(line, ' ')
	if sp1 < 0 {
		return
	}
	rest := line[sp1+1:]
	sp2 := bytes.IndexByte(rest, ' ')
	if sp2 < 0 {
		return
	}
	target := rest[:sp2]
	if !bytes.HasPrefix(rest[sp2+1:], []byte("HTTP/")) {
		return // not a well-formed HTTP/1 request line
	}
	q := bytes.IndexByte(target, '?')
	if q < 0 {
		return
	}
	for i := q + 1; i < len(target); i++ {
		target[i] = 0
	}
}

func redactHeaderValueBytes(value []byte, action headerValueRedaction) {
	switch action {
	case headerValueZero:
		for i := range value {
			value[i] = 0
		}
	case headerValueHash:
		digest := []byte("sha256:" + hex.EncodeToString(crypto.Hash(bytes.TrimSpace(value))))
		for i := range value {
			value[i] = 0
		}
		copy(value, digest)
	}
}

func normalizeHeaderFragments(frags []string) []string {
	out := make([]string, 0, len(frags))
	for _, frag := range frags {
		frag = strings.ToLower(strings.TrimSpace(frag))
		if frag != "" {
			out = append(out, frag)
		}
	}
	return out
}

// l7CaptureAuthorized is the consent gate — now THREE explicit statements
// (U-003 + EBPF-001): the enable flag, the per-tenant consent (matching the
// agent's bound tenant), and a non-empty process-scope allowlist naming the
// opted-in workloads. Host-wide capture is not expressible.
func l7CaptureAuthorized(cfg *Config) (bool, string) {
	if !cfg.L7CaptureEnabled {
		return false, "TLS-plaintext capture is OFF by default (set l7_capture_enabled + per-tenant consent + l7_capture_scope; U-003)"
	}
	if cfg.L7CaptureConsentTenant == "" {
		return false, "l7_capture_enabled without l7_capture_consent_tenant — consent must name the tenant explicitly (U-003)"
	}
	if cfg.L7CaptureConsentTenant != cfg.TenantID {
		return false, fmt.Sprintf("l7_capture_consent_tenant %q does not match this agent's tenant %q — capture stays off (U-003)",
			cfg.L7CaptureConsentTenant, cfg.TenantID)
	}
	if len(cfg.L7CaptureScope) == 0 {
		return false, "l7_capture_enabled without l7_capture_scope — capture must name the opted-in workloads (pid:/exe:/cgroup:), never the whole host (EBPF-001)"
	}
	return true, ""
}

// redactPayload applies the capture-boundary policy IN PLACE on p (the
// caller's private copy) and returns it. Length is preserved so protocol
// framing (e.g. Content-Length accounting) stays parseable; the zeroed
// region is the retained-plaintext kill zone.
func redactPayload(p []byte, mode string) []byte {
	return redactPayloadWithPolicy(p, mode, headerValuePolicy{})
}

// redactPayloadWithPolicy is redactPayload plus deployment-supplied header
// identity fragments and optional hash-all-header-values behavior.
func redactPayloadWithPolicy(p []byte, mode string, policy headerValuePolicy) []byte {
	policy.identityFragments = normalizeHeaderFragments(policy.identityFragments)
	if mode == RedactMetadata {
		policy.metadataOnly, policy.hashAllValues = true, false
	}
	if mode == RedactFull {
		return p
	}
	if mode == RedactLengthOnly {
		// The kernel window is 0 in this mode, so p is normally already
		// empty — this is defense in depth for any other caller.
		for i := range p {
			p[i] = 0
		}
		return p
	}
	keep := redactKeepPrefix
	if i := bytes.Index(p, headerTerminator); i >= 0 {
		keep = i + len(headerTerminator) // headers (metadata) survive; the body is zeroed
	}
	if bytes.HasPrefix(p, http2Preface) && keep < len(http2Preface) {
		keep = len(http2Preface)
	}
	// EBPF-006/EBPF-003: even in the kept (metadata) region, zero the
	// VALUES of credential-bearing headers: the standard auth/cookie family
	// plus common non-standard API-key/token/secret/credential headers.
	// Header names and line framing survive.
	kept := p
	if keep < len(p) {
		kept = p[:keep]
	}
	redactHeaderValues(kept, policy)
	// ING-16: zero query-string secrets in the request-line target too. Like a
	// credential-bearing header value, a query parameter (?token=, ?api_key=,
	// ?sig=) sits inside the kept metadata region and would otherwise survive
	// just because it precedes the body. The path and line framing stay.
	redactRequestTargetQuery(kept)
	if keep >= len(p) {
		return p
	}
	z := p[keep:]
	for i := range z {
		z[i] = 0
	}
	return p
}

// validRedactionMode reports whether mode is a known capture-boundary policy.
func validRedactionMode(mode string) bool { return l7redact.ValidMode(mode) }

// parsesHeaders reports whether mode keeps an HTTP header window for the
// in-memory parse (and so needs the per-stream DPR-340 state).
func parsesHeaders(mode string) bool { return mode == RedactHeaders || mode == RedactMetadata }
