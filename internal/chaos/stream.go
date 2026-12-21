// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package chaos

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Stream faults (FX-48, F47). The UDP proxy's datagram dice do not describe
// how a TCP or HTTP path fails: there the unit is the connection. A
// connection is reset as soon as it opens, every chunk arrives late, or the
// reply stops partway. TCPProxy injects those three faults into the connections
// explicitly pointed at its loopback listener, with the same blast-radius
// rules as the UDP proxy: a harness, never on a serving path, reachable from
// no API.

// StreamFault is a connection-level fault for the TCP proxy.
type StreamFault struct {
	// ResetPct resets this share of new connections (0–100) as soon as they
	// are accepted, before any byte passes. The TCP handshake has completed
	// by then, so a connect-only probe still succeeds; anything that sends or
	// reads data sees the reset.
	ResetPct int `json:"reset_pct"`
	// LatencyMs delays each chunk forwarded, in both directions.
	LatencyMs int `json:"latency_ms"`
	// CutAfterBytes resets a connection once this many reply bytes have
	// reached the client: a stream that dies mid-response. 0 never cuts.
	CutAfterBytes int64 `json:"cut_after_bytes"`
}

// Validate bounds the fault (fail closed on nonsense).
func (f StreamFault) Validate() error {
	if f.ResetPct < 0 || f.ResetPct > 100 {
		return fmt.Errorf("chaos: reset_pct %d out of range [0,100]", f.ResetPct)
	}
	if f.LatencyMs < 0 || f.LatencyMs > 60_000 {
		return fmt.Errorf("chaos: latency_ms %d out of range [0,60000]", f.LatencyMs)
	}
	if f.CutAfterBytes < 0 {
		return fmt.Errorf("chaos: cut_after_bytes %d is negative", f.CutAfterBytes)
	}
	return nil
}

// StreamStats counts what the proxy did to the connections it accepted.
type StreamStats struct {
	Accepted, Reset, Cut uint64
}

// TCPProxy forwards each accepted connection to its target, applying the
// fault current when the connection arrived.
type TCPProxy struct {
	listener net.Listener
	target   string

	mu    sync.Mutex
	fault StreamFault
	rng   *rand.Rand

	accepted, reset, cut atomic.Uint64
	conns                sync.WaitGroup
}

// NewTCPProxy listens on an ephemeral loopback port toward target
// ("host:port"). Faults start at the given value (validated, fail closed).
func NewTCPProxy(target string, f StreamFault) (*TCPProxy, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, fmt.Errorf("chaos: target %s: %w", target, err)
	}
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, fmt.Errorf("chaos: listen: %w", err)
	}
	return &TCPProxy{listener: ln, target: target, fault: f,
		rng: rand.New(rand.NewSource(time.Now().UnixNano())), //nolint:gosec // fault dice, not crypto
	}, nil
}

// Addr is the proxy's listen address: point the test target here.
func (p *TCPProxy) Addr() string { return p.listener.Addr().String() }

// SetFault swaps the fault for connections accepted from now on. An invalid
// fault is rejected and the previous one kept.
func (p *TCPProxy) SetFault(f StreamFault) error {
	if err := f.Validate(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fault = f
	return nil
}

// Stats reports the connections accepted, reset and cut so far.
func (p *TCPProxy) Stats() StreamStats {
	return StreamStats{Accepted: p.accepted.Load(), Reset: p.reset.Load(), Cut: p.cut.Load()}
}

// decide snapshots the fault for one new connection and rolls its reset.
func (p *TCPProxy) decide() (StreamFault, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.fault, p.fault.ResetPct > 0 && p.rng.Intn(100) < p.fault.ResetPct
}

// Run accepts connections until ctx ends, then closes the listener and waits
// for the connections it is forwarding.
func (p *TCPProxy) Run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { _ = p.listener.Close() })
	defer stop()
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			p.conns.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("chaos: accept: %w", err)
		}
		p.accepted.Add(1)
		fault, reset := p.decide()
		if reset {
			p.reset.Add(1)
			resetConn(conn)
			continue
		}
		p.conns.Add(1)
		go func() {
			defer p.conns.Done()
			p.forward(ctx, conn, fault)
		}()
	}
}

// forward pumps one connection both ways under its fault.
func (p *TCPProxy) forward(ctx context.Context, client net.Conn, fault StreamFault) {
	var dialer net.Dialer
	upstream, err := dialer.DialContext(ctx, "tcp", p.target)
	if err != nil {
		resetConn(client)
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = client.Close(); _ = upstream.Close() })
	defer stop()
	delay := time.Duration(fault.LatencyMs) * time.Millisecond
	done := make(chan struct{}, 2)
	go func() {
		pump(upstream, client, delay, 0, nil)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		if pump(client, upstream, delay, fault.CutAfterBytes, &p.cut) {
			resetConn(client)
			_ = upstream.Close()
		} else if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = client.Close()
	_ = upstream.Close()
}

// pump copies src to dst, sleeping before each chunk. With a byte limit it
// stops once that many bytes are written and reports a cut.
func pump(dst io.Writer, src io.Reader, delay time.Duration, limit int64, cuts *atomic.Uint64) bool {
	buf := make([]byte, 16<<10)
	var sent int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if delay > 0 {
				time.Sleep(delay)
			}
			chunk := buf[:n]
			if limit > 0 && sent+int64(n) >= limit {
				chunk = buf[:limit-sent]
				if _, werr := dst.Write(chunk); werr == nil {
					cuts.Add(1)
					return true
				}
				return false
			}
			if _, werr := dst.Write(chunk); werr != nil {
				return false
			}
			sent += int64(n)
		}
		if err != nil {
			return false
		}
	}
}

// resetConn closes with SO_LINGER 0, so the peer sees a reset rather than an
// orderly end of stream.
func resetConn(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}
