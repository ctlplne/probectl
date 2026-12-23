// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/ctlplne/probectl/internal/crypto"
)

// SIP canary: does a phone server answer, and how fast. It asks with OPTIONS, the request that phone
// systems send each other to see whether the other side is alive (RFC 3261 section 11). No call is
// placed, no phone rings and nothing is registered, so it needs no account on the server.
//
// Any answer but a server error (500 and up) says that the server works: one that wants a login
// first, or knows no such user, is alive too. The status and its words are in the result.
const (
	sipType = "sip"
	// maxSIPAnswer bounds one answer, its body included.
	maxSIPAnswer = 64 << 10
	// maxSIPText bounds what a server says about itself, and what it answers in words.
	maxSIPText = 120
)

var sipTransports = []string{"udp", "tcp", "tls"}

// DefaultSIPPort is where a phone server listens unless someone moved it.
func DefaultSIPPort(transport string) string {
	if strings.EqualFold(strings.TrimSpace(transport), "tls") {
		return "5061"
	}
	return "5060"
}

type sipCanary struct {
	guard     *TargetGuard
	target    string
	host      string
	port      string
	transport string
	caFile    string
	count     int
	dscp      int
	timeout   time.Duration // for one answer
}

// NewSIP builds the SIP canary. The target is a host, with a port when it is not the usual one.
// Params: transport (udp, tcp or tls), port, dscp (0-63), ca_file (tls), and count, how often one
// run asks over UDP, where a packet can get lost. Over a connection it asks once.
func NewSIP(cfg Config) (Canary, error) {
	p := cfg.Params
	c := &sipCanary{
		guard: GuardFromParams(p), target: strings.TrimSpace(cfg.Target),
		transport: cmp.Or(strings.ToLower(strings.TrimSpace(p["transport"])), "udp"),
		caFile:    p["ca_file"], count: 3, timeout: cfg.Timeout,
	}
	if !slices.Contains(sipTransports, c.transport) {
		return nil, fmt.Errorf("sip: unknown transport %q (udp, tcp, tls)", c.transport)
	}
	host, port, err := splitTarget(c.target, cmp.Or(p["port"], DefaultSIPPort(c.transport)))
	if err != nil {
		return nil, fmt.Errorf("sip: %w", err)
	}
	c.host, c.port = strings.Trim(host, "[]"), port
	// The host goes into the lines of the request.
	if strings.ContainsFunc(c.host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("<>;@,\"", r)
	}) {
		return nil, errors.New("sip: the target is not a host name or an IP address")
	}
	if err := c.guard.CheckHost(c.host); err != nil {
		return nil, fmt.Errorf("sip: %w", err)
	}
	if c.timeout <= 0 {
		c.timeout = 3 * time.Second
	}
	if err := intParam("sip", p, "count", &c.count, 1, 100); err != nil {
		return nil, err
	}
	if err := intParam("sip", p, "dscp", &c.dscp, 0, 63); err != nil {
		return nil, err
	}
	if c.transport != "udp" {
		c.count = 1
	}
	return c, nil
}

// Describe returns the SIP canary spec.
func (c *sipCanary) Describe() Spec {
	return Spec{Type: sipType, Version: "1", Description: "SIP server answer (OPTIONS), response time and loss"}
}

// Run asks the server and reports its answer, how long it took and how many answers were lost.
func (c *sipCanary) Run(ctx context.Context) (Result, error) {
	start := time.Now()
	res := Result{Type: sipType, Target: c.target, StartedAt: start, Metrics: map[string]float64{}, Attributes: map[string]string{
		"network.transport":      strings.Replace(c.transport, "tls", "tcp", 1),
		"network.protocol.name":  sipType,
		"server.address":         c.host,
		"server.port":            c.port,
		"probectl.sip.transport": c.transport,
	}}
	roots, err := trustRoots("sip", c.caFile)
	if err != nil {
		return res, err // configuration fault (bad ca_file)
	}
	conn, err := c.dial(ctx, &res)
	if err == nil && c.transport == "tls" {
		var capture tlsCapture
		conn, err = c.secure(ctx, conn, capturingTLS(c.host, roots, &capture), &res)
		state, verified := capture.snapshot()
		attachTLS(&res, state, verified, start)
	}
	if err != nil {
		res.Duration, res.Error = time.Since(start), "sip: "+err.Error()
		return res, nil
	}
	defer conn.Close()

	call, err := newSIPCall(conn, c)
	if err != nil {
		return res, err
	}
	samples := make([]time.Duration, c.count)
	var (
		last   sipAnswer
		closed bool // the host itself says that nothing listens there
	)
	for i := range samples {
		samples[i] = -1
		if ctx.Err() != nil {
			continue
		}
		asked := time.Now()
		answer, err := call.ask(ctx, i+1, asked.Add(c.timeout))
		closed = closed || errors.Is(err, syscall.ECONNREFUSED)
		if err == nil {
			samples[i], last = time.Since(asked), answer
		}
	}
	res.Duration = time.Since(start)
	stats := computeLatencyStats(samples, c.count)
	for name, value := range stats.latencyMetrics("rtt") {
		res.Metrics[name] = value
	}
	if stats.Received == 0 {
		at := net.JoinHostPort(c.host, c.port) + " over " + strings.ToUpper(c.transport)
		if res.Error = fmt.Sprintf("no answer from the phone server at %s (asked %d times)", at, c.count); closed {
			res.Error = "nothing listens at " + at
		}
		return res, nil
	}
	res.Metrics["sip.status"] = float64(last.status)
	res.Attributes["probectl.sip.status_code"] = strconv.Itoa(last.status)
	res.Attributes["probectl.sip.reason"] = last.reason
	if last.server != "" {
		res.Attributes["probectl.sip.server"] = last.server
	}
	if res.Success = last.status < 500; !res.Success {
		res.Error = strings.TrimSpace(fmt.Sprintf("the phone server answers %d %s", last.status, last.reason))
	}
	return res, nil
}

// dial opens the socket through the SSRF guard. A connection reports how long it took.
func (c *sipCanary) dial(ctx context.Context, res *Result) (net.Conn, error) {
	network, began := res.Attributes["network.transport"], time.Now()
	dialer := net.Dialer{Timeout: c.timeout, Control: c.guard.DialControl(dialControl(c.dscp))}
	conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(c.host, c.port))
	if err != nil {
		return nil, err
	}
	if network == "tcp" {
		res.Metrics["sip.connect.ms"] = round(msf(time.Since(began)), 3)
	}
	attachPeer(res, conn.RemoteAddr().String())
	return conn, nil
}

// secure runs the TLS handshake. The caller owns the connection only when it succeeds.
func (c *sipCanary) secure(ctx context.Context, conn net.Conn, config *tls.Config, res *Result) (net.Conn, error) {
	began := time.Now()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	secured := tls.Client(conn, config)
	if err := secured.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("the encrypted connection to %s failed: %w", net.JoinHostPort(c.host, c.port), err)
	}
	res.Metrics["sip.tls.ms"] = round(msf(time.Since(began)), 3)
	return secured, nil
}

// sipCall is one run's conversation with a server: every request in it has the same Call-ID.
type sipCall struct {
	conn      net.Conn
	limit     *io.LimitedReader // of a connection; nil over UDP
	stream    *textproto.Reader // of a connection; nil over UDP
	uri       string
	via       string
	transport string
	id, tag   string
}

func newSIPCall(conn net.Conn, c *sipCanary) (*sipCall, error) {
	random, err := crypto.Random(16)
	if err != nil {
		return nil, fmt.Errorf("sip: %w", err)
	}
	server := c.host
	if strings.Contains(server, ":") {
		server = "[" + server + "]"
	}
	if c.port != DefaultSIPPort(c.transport) {
		server += ":" + c.port
	}
	call := &sipCall{
		conn: conn, uri: "sip:" + server, via: "SIP/2.0/" + strings.ToUpper(c.transport), transport: c.transport,
		id: hex.EncodeToString(random[:8]), tag: hex.EncodeToString(random[8:]),
	}
	if c.transport != "udp" {
		call.limit = &io.LimitedReader{R: conn}
		call.stream = textproto.NewReader(bufio.NewReader(call.limit))
	}
	return call, nil
}

// request writes the OPTIONS request. rport asks the server to answer to the port that the request
// came from, which a firewall between the two may have changed.
func (s *sipCall) request(seq int) []byte {
	local := s.conn.LocalAddr().String()
	contact := local
	if s.transport != "udp" {
		contact += ";transport=" + s.transport
	}
	return []byte(strings.Join([]string{
		"OPTIONS " + s.uri + " SIP/2.0",
		fmt.Sprintf("Via: %s %s;branch=z9hG4bK%s%d;rport", s.via, local, s.tag, seq),
		"Max-Forwards: 70",
		"From: <sip:probectl@" + local + ">;tag=" + s.tag,
		"To: <" + s.uri + ">",
		"Call-ID: " + s.id,
		fmt.Sprintf("CSeq: %d OPTIONS", seq),
		"Contact: <sip:probectl@" + contact + ">",
		"Accept: application/sdp",
		"User-Agent: probectl",
		"Content-Length: 0",
		"", "",
	}, "\r\n"))
}

// ask sends one request and waits for its final answer. What a server says before that (100
// Trying) and what answers something else is skipped.
func (s *sipCall) ask(ctx context.Context, seq int, deadline time.Time) (sipAnswer, error) {
	if own, ok := ctx.Deadline(); ok && own.Before(deadline) {
		deadline = own
	}
	stop := context.AfterFunc(ctx, func() { _ = s.conn.SetDeadline(time.Now()) })
	defer stop()
	if err := s.conn.SetDeadline(deadline); err != nil {
		return sipAnswer{}, err
	}
	if _, err := s.conn.Write(s.request(seq)); err != nil {
		return sipAnswer{}, err
	}
	for {
		answer, err := s.read()
		if err != nil {
			return sipAnswer{}, err
		}
		if answer.callID == s.id && answer.seq == seq && answer.status >= 200 {
			return answer, nil
		}
	}
}

// read returns the next answer. A datagram that is none is skipped; on a connection it ends the
// conversation, because nobody knows where the next answer starts.
func (s *sipCall) read() (sipAnswer, error) {
	if s.stream != nil {
		s.limit.N = maxSIPAnswer
		answer, err := parseSIPAnswer(s.stream)
		if err == nil && answer.length > 0 {
			_, err = io.CopyN(io.Discard, s.stream.R, int64(min(answer.length, maxSIPAnswer)))
		}
		return answer, err
	}
	packet := make([]byte, maxSIPAnswer)
	n, err := s.conn.Read(packet)
	if err != nil {
		return sipAnswer{}, err
	}
	answer, err := parseSIPAnswer(textproto.NewReader(bufio.NewReader(bytes.NewReader(packet[:n]))))
	if err != nil {
		return sipAnswer{}, nil
	}
	return answer, nil
}

type sipAnswer struct {
	status int
	reason string
	server string
	callID string
	seq    int
	length int
}

// parseSIPAnswer reads the first line and the headers of an answer. The body stays in the reader.
func parseSIPAnswer(r *textproto.Reader) (sipAnswer, error) {
	line, err := r.ReadLine()
	for err == nil && line == "" { // a server keeps a connection open with empty lines
		line, err = r.ReadLine()
	}
	if err != nil {
		return sipAnswer{}, err
	}
	version, rest, _ := strings.Cut(line, " ")
	code, reason, _ := strings.Cut(rest, " ")
	status, err := strconv.Atoi(code)
	if version != "SIP/2.0" || err != nil || status < 100 || status > 699 {
		return sipAnswer{}, errors.New("not a SIP answer")
	}
	headers, err := r.ReadMIMEHeader()
	if err != nil {
		return sipAnswer{}, err
	}
	// Some headers have a short form: i for Call-ID, l for Content-Length.
	get := func(names ...string) string {
		for _, name := range names {
			if value := strings.TrimSpace(headers.Get(name)); value != "" {
				return value
			}
		}
		return ""
	}
	seq, _, _ := strings.Cut(get("CSeq"), " ")
	answer := sipAnswer{
		status: status, reason: plainText(reason, maxSIPText), callID: get("Call-ID", "i"),
		server: plainText(get("Server", "User-Agent"), maxSIPText),
	}
	if answer.seq, err = strconv.Atoi(seq); err != nil {
		return sipAnswer{}, errors.New("a SIP answer without a sequence number")
	}
	if length := get("Content-Length", "l"); length != "" {
		if answer.length, err = strconv.Atoi(length); err != nil || answer.length < 0 {
			return sipAnswer{}, errors.New("a SIP answer with a bad length")
		}
	}
	return answer, nil
}

// plainText keeps the printable part of what a server said, up to limit characters.
func plainText(s string, limit int) string {
	kept := []rune(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s))
	return strings.TrimSpace(string(kept[:min(len(kept), limit)]))
}
