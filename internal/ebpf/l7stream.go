// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"bytes"
	"sync"
)

// streamRedactor carries the one fact the per-chunk boundary cannot see on its
// own (DPR-340): whether an HTTP/1 message's headers have already ended on this
// stream. redactPayloadWithPolicy judges each chunk alone, so under "headers"
// redaction a body-only continuation chunk was treated as headers and kept its
// first redactKeepPrefix bytes, or everything up to a "\r\n\r\n" inside the
// body. With the stream's state, a chunk that continues a message whose headers
// ended is body and is zeroed whole.
//
// A stream is one direction of one connection of one process. Only streams that
// have shown an HTTP/1 message start are tracked: other protocols keep the
// per-chunk rule, which protocol detection relies on. State is bounded. At
// capacity, unknown streams are zeroed whole; evicting an established body
// stream would make its next chunk look like safe headers.
type streamRedactor struct {
	mu       sync.Mutex
	state    map[streamKey]streamState
	max      int
	overflow uint64 // chunks zeroed because no safe stream slot was available
}

type streamKey struct {
	pid  uint32
	conn uint64
	read bool
}

type streamState uint8

const (
	streamInHeaders streamState = iota + 1 // an HTTP/1 message started; its headers have not ended
	streamInBody                           // headers ended; no next message is trusted without framing
)

// maxRedactorStreams bounds the tracked streams (one entry per direction of a
// live HTTP/1 connection).
const maxRedactorStreams = 8192

func newStreamRedactor() *streamRedactor {
	return &streamRedactor{state: map[streamKey]streamState{}, max: maxRedactorStreams}
}

// http1Methods are the request-line methods that open an HTTP/1 request.
var http1Methods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("DELETE "), []byte("HEAD "),
	[]byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "), []byte("TRACE "),
}

// startsHTTP1Message reports whether p begins an HTTP/1 request or response.
func startsHTTP1Message(p []byte) bool {
	if bytes.HasPrefix(p, []byte("HTTP/1.")) {
		return true
	}
	for _, m := range http1Methods {
		if bytes.HasPrefix(p, m) {
			return true
		}
	}
	return false
}

// redact applies the capture boundary to p (the caller's private copy) with
// the stream's history, and returns it. Modes without a header window
// ("length", "full") are stream-independent and go straight to
// redactPayloadWithPolicy.
func (r *streamRedactor) redact(key streamKey, p []byte, mode string, policy headerValuePolicy) []byte {
	if r == nil || !parsesHeaders(mode) {
		return redactPayloadWithPolicy(p, mode, policy)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st, tracked := r.state[key]
	// A body can begin with a byte sequence that resembles an HTTP start line.
	// TLS library call boundaries do not prove message framing, so the stream
	// cannot reopen headers from those bytes (docs/guardrails.md G7-6).
	if tracked && st == streamInBody {
		for i := range p {
			p[i] = 0
		}
		return p
	}
	if !tracked && len(r.state) >= r.max {
		r.overflow++
		for i := range p {
			p[i] = 0
		}
		return p
	}
	switch {
	case startsHTTP1Message(p):
		r.set(key, streamInHeaders)
	case !tracked:
		return redactPayloadWithPolicy(p, mode, policy) // not an HTTP/1 stream we know
	}
	// A message start, or a continuation of headers still open: the headers
	// survive up to their terminator, as in the per-chunk rule.
	out := redactPayloadWithPolicy(p, mode, policy)
	if bytes.Contains(out, headerTerminator) {
		r.set(key, streamInBody)
	}
	return out
}

// set records a stream's state. Callers admit a new stream only below the bound.
func (r *streamRedactor) set(key streamKey, st streamState) {
	r.state[key] = st
}

// OverflowRedactions reports how many chunks were fully zeroed because the
// bounded state table could not safely classify a new stream.
func (r *streamRedactor) OverflowRedactions() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.overflow
}
