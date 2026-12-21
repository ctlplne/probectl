// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ctlplne/probectl/internal/agent"
	"github.com/ctlplne/probectl/internal/l7redact"
	"github.com/ctlplne/probectl/internal/threat/dnstap"
)

// dnstapListenTick is how often completed minutes are published and sent.
const dnstapListenTick = 5 * time.Second

// dnstapQueueLimit bounds the captures kept while the control plane is
// unreachable: about two hours of minutes.
const dnstapQueueLimit = 120

type dnstapListenOptions struct {
	socket, source                  string
	print, lookups                  bool
	grace                           time.Duration
	evidenceAddr, identity, key, ca string
	serverName                      string
	// sendLookups delivers lookup minutes (--lookups); nil leaves them off.
	sendLookups dnstapLookupSend
}

// cmdDNSTapListen runs on the resolver host. It serves the resolver's live
// dnstap stream on a local socket, reduces it to the same per-minute counts
// as `dnstap submit` reduces a closed file, and sends each completed minute
// over the evidence connection. Names and client addresses never leave the
// host, unless --lookups opts in to the DNS detectors (FX-48, F37): then each
// client lookup also goes, reduced here to the client's address, its
// registered domain and the raw name's keyed features (D-65); the raw name
// still never leaves. With --print it sends nothing and prints the minutes
// instead.
func cmdDNSTapListen(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("probectl dnstap listen", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var o dnstapListenOptions
	flags.StringVar(&o.socket, "socket", "", "unix socket the resolver writes its dnstap stream to")
	flags.StringVar(&o.source, "source", "", "exact operator-configured resolver source reference")
	flags.BoolVar(&o.print, "print", false, "print each completed minute instead of sending it (a local check)")
	flags.BoolVar(&o.lookups, "lookups", false, "also send each client lookup, reduced here to the client address, registered domain and keyed name features, to the DGA and exfiltration detectors")
	flags.DurationVar(&o.grace, "grace", dnstap.DefaultLiveGrace, "how long after a minute ends to wait for frames in flight")
	flags.StringVar(&o.evidenceAddr, "evidence-addr", "", "agent evidence mTLS address")
	flags.StringVar(&o.identity, "evidence-cert", "", "enrolled evidence certificate path")
	flags.StringVar(&o.key, "evidence-key", "", "enrolled evidence key path")
	flags.StringVar(&o.ca, "evidence-ca", "", "control-plane CA path")
	flags.StringVar(&o.serverName, "evidence-server-name", "", "optional certificate server name")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	sending := !o.print
	if flags.NArg() != 0 || o.socket == "" || !dnstap.ValidSourceRef(o.source) || o.grace <= 0 || o.grace >= time.Minute ||
		sending && (o.evidenceAddr == "" || o.identity == "" || o.key == "" || o.ca == "") {
		fmt.Fprintln(stderr, "dnstap listen: socket, exact source and (unless --print) the mTLS identity are required")
		return 2
	}
	send, sendLookups, done, err := dnstapSender(o, stdout)
	if err != nil {
		fmt.Fprintln(stderr, "dnstap listen:", err)
		return 1
	}
	defer done()
	o.sendLookups = sendLookups
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveDNSTapLive(ctx, o, send, stderr); err != nil {
		fmt.Fprintln(stderr, "dnstap listen:", err)
		return 1
	}
	return 0
}

type dnstapSend func(context.Context, dnstap.ClosedCapture) error

type dnstapLookupSend func(context.Context, dnstap.LookupMinute) error

// dnstapLookupLine is a lookup minute's receipt line: counts only, never a
// name or an address.
type dnstapLookupLine struct {
	From       time.Time `json:"from"`
	Lookups    int       `json:"lookups"`
	Dropped    uint32    `json:"dropped_lookups"`
	DNSSignals *uint32   `json:"dns_signals,omitempty"`
}

type dnstapMinuteLine struct {
	From            time.Time                       `json:"from"`
	To              time.Time                       `json:"to"`
	Intervals       []dnstap.ResolverIntervalCounts `json:"intervals,omitempty"`
	ClientResponses uint32                          `json:"client_responses"`
	Outside         uint32                          `json:"outside_responses"`
	PressureSignals *uint32                         `json:"pressure_signals,omitempty"`
	EvidenceDigest  string                          `json:"evidence_sha256,omitempty"`
}

// dnstapSender prints each capture (--print) or sends it over the evidence
// connection and prints its receipt, one JSON line per capture. With
// --lookups the second sender does the same for lookup minutes; it is nil
// otherwise.
func dnstapSender(o dnstapListenOptions, stdout io.Writer) (dnstapSend, dnstapLookupSend, func(), error) {
	out := json.NewEncoder(stdout)
	line := func(c dnstap.ClosedCapture) dnstapMinuteLine {
		return dnstapMinuteLine{From: c.Intervals[0].From, To: c.Intervals[len(c.Intervals)-1].To,
			ClientResponses: c.Selected, Outside: c.Outside}
	}
	lookupLine := func(m dnstap.LookupMinute) dnstapLookupLine {
		return dnstapLookupLine{From: m.From, Lookups: len(m.Lookups), Dropped: m.Dropped}
	}
	if o.print {
		var lookups dnstapLookupSend
		if o.lookups {
			lookups = func(_ context.Context, m dnstap.LookupMinute) error { return out.Encode(lookupLine(m)) }
		}
		return func(_ context.Context, c dnstap.ClosedCapture) error {
			l := line(c)
			l.Intervals = c.Intervals
			return out.Encode(l)
		}, lookups, func() {}, nil
	}
	client, err := agent.DialEntityEvidence(o.evidenceAddr, o.identity, o.key, o.ca, o.serverName)
	if err != nil {
		return nil, nil, nil, errors.New("verified resolver evidence identity is unavailable")
	}
	var lookups dnstapLookupSend
	if o.lookups {
		lookups = func(ctx context.Context, m dnstap.LookupMinute) error {
			receipt, err := client.SubmitResolverDNSLookups(ctx, o.source, m)
			if err != nil {
				return err
			}
			l := lookupLine(m)
			signals := receipt.GetSignals()
			l.DNSSignals = &signals
			return out.Encode(l)
		}
	}
	return func(ctx context.Context, c dnstap.ClosedCapture) error {
		receipt, err := client.SubmitResolverDNS(ctx, o.source, c)
		if err != nil {
			return err
		}
		l := line(c)
		signals := receipt.GetPressureSignals()
		l.PressureSignals, l.EvidenceDigest = &signals, hex.EncodeToString(receipt.GetEvidenceDigest())
		return out.Encode(l)
	}, lookups, func() { _ = client.Close() }, nil
}

// listenDNSTapSocket opens the resolver's socket. A leftover socket file is
// replaced only when nothing answers on it, and anything else at the path is
// refused. The resolver's user needs write access (mode 0660).
func listenDNSTapSocket(path string) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("another listener already serves %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// serveDNSTapLive accepts resolver connections until ctx ends, publishing
// completed minutes every tick and sending them oldest first.
func serveDNSTapLive(ctx context.Context, o dnstapListenOptions, send dnstapSend, stderr io.Writer) error {
	ln, err := listenDNSTapSocket(o.socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	reducer := dnstap.NewLiveReducer(o.grace)
	streams := &dnstapStreams{open: map[net.Conn]struct{}{}}
	var collector *dnstap.LookupCollector
	if o.sendLookups != nil {
		// D-65: the token key is this process's own and never leaves it.
		collector, streams.key = dnstap.NewLookupCollector(o.grace), l7redact.NewDNSKey()
	}
	streams.lookups = collector
	go streams.accept(ln, reducer, stderr)
	q := &dnstapQueue[dnstap.ClosedCapture]{send: send, log: stderr, what: "capture"}
	lq := &dnstapQueue[dnstap.LookupMinute]{send: o.sendLookups, log: stderr, what: "lookup minute"}
	publish := func(now time.Time) {
		q.add(reducer.Close(now))
		if collector != nil {
			lq.add(collector.Close(now))
		}
	}
	tick := time.NewTicker(dnstapListenTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = ln.Close()
			streams.closeAll()
			publish(time.Now())
			flush, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			q.deliver(flush, time.Now())
			lq.deliver(flush, time.Now())
			cancel()
			return nil
		case now := <-tick.C:
			publish(now)
			q.deliver(ctx, now)
			lq.deliver(ctx, now)
		}
	}
}

type dnstapStreams struct {
	mu   sync.Mutex
	open map[net.Conn]struct{}
	wg   sync.WaitGroup
	// lookups, when set, collects each client lookup reduced under key.
	lookups *dnstap.LookupCollector
	key     []byte
}

// serve reads one resolver connection into the reducer and, with lookups on,
// the lookup collector.
func (s *dnstapStreams) serve(conn net.Conn, reducer *dnstap.LiveReducer) error {
	observe := func(o dnstap.ResolverObservation) { reducer.Observe(o, time.Now()) }
	if s.lookups == nil {
		return dnstap.ServeStream(conn, observe)
	}
	return dnstap.ServeStreamLookups(conn, observe, s.key, func(l dnstap.ResolverLookup) { s.lookups.Observe(l, time.Now()) })
}

func (s *dnstapStreams) accept(ln net.Listener, reducer *dnstap.LiveReducer, stderr io.Writer) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.open[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			reducer.StreamOpened(time.Now())
			err := s.serve(conn, reducer)
			reducer.StreamClosed(time.Now())
			_ = conn.Close()
			s.mu.Lock()
			delete(s.open, conn)
			s.mu.Unlock()
			if err != nil && !errors.Is(err, dnstap.ErrStreamEnded) {
				fmt.Fprintln(stderr, "dnstap listen: resolver stream refused:", err)
			}
		}()
	}
}

func (s *dnstapStreams) closeAll() {
	s.mu.Lock()
	for conn := range s.open {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// dnstapQueue keeps published captures (or lookup minutes) until they are
// delivered. Each is sent unchanged until it is accepted, so a retry is an
// exact replay the control plane recognizes; it is dropped only when refused
// for good.
type dnstapQueue[T any] struct {
	send    func(context.Context, T) error
	log     io.Writer
	what    string
	pending []T
	retryAt time.Time
	backoff time.Duration
}

func (q *dnstapQueue[T]) add(items []T) {
	q.pending = append(q.pending, items...)
	if over := len(q.pending) - dnstapQueueLimit; over > 0 {
		fmt.Fprintf(q.log, "dnstap listen: dropped %d oldest unsent %ss\n", over, q.what)
		q.pending = q.pending[over:]
	}
}

func (q *dnstapQueue[T]) deliver(ctx context.Context, now time.Time) {
	if q.send == nil || now.Before(q.retryAt) {
		return
	}
	for len(q.pending) > 0 {
		err := q.send(ctx, q.pending[0])
		switch {
		case err == nil:
			q.pending, q.backoff = q.pending[1:], 0
		case dnstapRefused(err):
			fmt.Fprintf(q.log, "dnstap listen: %s refused and dropped: %v\n", q.what, err)
			q.pending = q.pending[1:]
		default:
			q.backoff = min(max(2*q.backoff, dnstapListenTick), time.Minute)
			q.retryAt = now.Add(q.backoff)
			fmt.Fprintln(q.log, "dnstap listen: send failed, retrying:", err)
			return
		}
	}
}

// dnstapRefused reports a refusal no retry can change: evidence the control
// plane finds invalid, minutes it already holds different counts for, or
// lookups a control plane without the DNS detectors does not take.
func dnstapRefused(err error) bool {
	if errors.Is(err, agent.ErrEvidenceBatchInvalid) {
		return true
	}
	switch status.Code(err) {
	case codes.InvalidArgument, codes.AlreadyExists, codes.Unimplemented:
		return true
	}
	return false
}
