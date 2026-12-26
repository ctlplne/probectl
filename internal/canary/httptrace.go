// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"crypto/tls"
	"net/http/httptrace"
	"sync"
	"time"
)

// phaseTimer records the per-phase durations of an HTTP request via httptrace.
// It keeps the first occurrence of each phase, so when a request follows
// redirects the breakdown reflects the initial connection rather than the last
// hop.
type phaseTimer struct {
	mu                            sync.Mutex
	dnsStart, connStart, tlsStart time.Time
	dns, connect, tlsHS, ttfb     time.Duration
	peerAddr                      string
	unresolved                    string // the name that is being looked up, or that got no address
}

// ClientTrace callbacks can finish after a canceled request returns. Protect
// the timing and peer fields from the caller's result snapshot and from other
// callbacks (docs/guardrails.md G7-12).
func (t *phaseTimer) clientTrace(start time.Time) *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(info httptrace.DNSStartInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.unresolved = info.Host
			if t.dnsStart.IsZero() {
				t.dnsStart = time.Now()
			}
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if info.Err == nil {
				t.unresolved = ""
			}
			if t.dns == 0 && !t.dnsStart.IsZero() {
				t.dns = time.Since(t.dnsStart)
			}
		},
		ConnectStart: func(_, _ string) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.connStart.IsZero() {
				t.connStart = time.Now()
			}
		},
		ConnectDone: func(_, _ string, _ error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.connect == 0 && !t.connStart.IsZero() {
				t.connect = time.Since(t.connStart)
			}
		},
		TLSHandshakeStart: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.tlsStart.IsZero() {
				t.tlsStart = time.Now()
			}
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.tlsHS == 0 && !t.tlsStart.IsZero() {
				t.tlsHS = time.Since(t.tlsStart)
			}
		},
		GotConn: func(info httptrace.GotConnInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.peerAddr = ""
			if info.Conn != nil {
				t.peerAddr = info.Conn.RemoteAddr().String()
			}
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.ttfb == 0 {
				t.ttfb = time.Since(start)
			}
		},
	}
}

// timedOutLookingUp names the host whose lookup had no answer when the time was up. The error of the request says so
// or not, by which of the two clocks ran out first.
func (t *phaseTimer) timedOutLookingUp() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.unresolved
}

func (t *phaseTimer) clearPeer() {
	t.mu.Lock()
	t.peerAddr = ""
	t.mu.Unlock()
}

func (t *phaseTimer) peer() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.peerAddr
}

// attachTiming writes the phase metrics that actually occurred onto res. A phase
// that did not happen (e.g. no DNS lookup for an IP target, no TLS for http://)
// is omitted rather than reported as zero.
func (t *phaseTimer) attachTiming(res *Result) {
	t.mu.Lock()
	dns, connect, tlsHS, ttfb := t.dns, t.connect, t.tlsHS, t.ttfb
	t.mu.Unlock()
	if dns > 0 {
		res.Metrics["http.dns.ms"] = round(msf(dns), 3)
	}
	if connect > 0 {
		res.Metrics["http.connect.ms"] = round(msf(connect), 3)
	}
	if tlsHS > 0 {
		res.Metrics["http.tls.ms"] = round(msf(tlsHS), 3)
	}
	if ttfb > 0 {
		res.Metrics["http.ttfb.ms"] = round(msf(ttfb), 3)
	}
}
