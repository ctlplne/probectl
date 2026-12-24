// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// phoneServer answers SIP requests on loopback the way answer says. It checks that each request
// is one that a real server would take.
type phoneServer struct {
	t      *testing.T
	answer func(asked int, request []byte) []string
}

func (p *phoneServer) reply(asked int, request []byte, write func([]byte)) {
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(request)))
	line, err := r.ReadLine()
	headers, headersErr := r.ReadMIMEHeader()
	if err != nil || headersErr != nil || !strings.HasPrefix(line, "OPTIONS sip:127.0.0.1") || !strings.HasSuffix(line, " SIP/2.0") {
		p.t.Errorf("not an OPTIONS request: %q", request)
		return
	}
	for _, name := range []string{"Via", "Max-Forwards", "From", "To", "Call-ID", "CSeq", "Contact", "Content-Length"} {
		if headers.Get(name) == "" {
			p.t.Errorf("the request has no %s: %q", name, request)
		}
	}
	for _, answer := range p.answer(asked, request) {
		answer = strings.NewReplacer("{id}", headers.Get("Call-ID"), "{seq}", headers.Get("CSeq"), "\n", "\r\n").Replace(answer)
		write([]byte(answer))
	}
}

func (p *phoneServer) udp() string {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { _ = conn.Close() })
	go func() {
		packet := make([]byte, 4096)
		for asked := 1; ; asked++ {
			n, from, err := conn.ReadFrom(packet)
			if err != nil {
				return
			}
			p.reply(asked, packet[:n], func(b []byte) { _, _ = conn.WriteTo(b, from) })
		}
	}()
	return conn.LocalAddr().String()
}

func (p *phoneServer) tcp(config *tls.Config) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		p.t.Fatal(err)
	}
	if config != nil {
		listener = tls.NewListener(listener, config)
	}
	p.t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				packet := make([]byte, 4096)
				for asked := 1; ; asked++ {
					n, err := conn.Read(packet)
					if err != nil {
						return
					}
					p.reply(asked, packet[:n], func(b []byte) { _, _ = conn.Write(b) })
				}
			}()
		}
	}()
	return listener.Addr().String()
}

const sipOK = "SIP/2.0 200 OK\nVia: SIP/2.0/UDP 127.0.0.1\nCall-ID: {id}\nCSeq: {seq}\nServer: Example PBX 7.1\nContent-Length: 0\n\n"

func runSIP(t *testing.T, target string, params map[string]string) Result {
	t.Helper()
	all := map[string]string{AllowPrivateParam: "true"}
	for k, v := range params {
		all[k] = v
	}
	c, err := NewSIP(Config{Type: "sip", Target: target, Timeout: 300 * time.Millisecond, Params: all})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSIPServerAnswers(t *testing.T) {
	server := &phoneServer{t: t, answer: func(int, []byte) []string {
		// It says first that it is trying, and somebody else's answer comes in between.
		return []string{
			"SIP/2.0 100 Trying\nCall-ID: {id}\nCSeq: {seq}\n\n",
			"SIP/2.0 503 Not Yours\nCall-ID: other\nCSeq: {seq}\n\n",
			"SIP/2.0 200 O\x01K\ni: {id}\nCSeq: {seq}\nServer: Example PBX 7.1\u202e\nl: 4\n\nbody",
		}
	}}
	for transport, target := range map[string]string{"udp": server.udp(), "tcp": server.tcp(nil)} {
		res := runSIP(t, target, map[string]string{"transport": transport})
		asked := map[string]float64{"udp": 3, "tcp": 1}[transport]
		if !res.Success || res.Error != "" || res.Target != target || res.Attributes["network.transport"] != transport ||
			res.Attributes["probectl.sip.status_code"] != "200" || res.Attributes["probectl.sip.reason"] != "OK" ||
			res.Attributes["probectl.sip.server"] != "Example PBX 7.1" {
			t.Fatalf("%s: %+v", transport, res)
		}
		if res.Metrics["packets.sent"] != asked || res.Metrics["packets.received"] != asked || res.Metrics["loss.ratio"] != 0 ||
			res.Metrics["sip.status"] != 200 || res.Metrics["rtt.avg.ms"] <= 0 {
			t.Fatalf("%s: %v", transport, res.Metrics)
		}
		if _, connected := res.Metrics["sip.connect.ms"]; connected != (transport == "tcp") {
			t.Fatalf("%s: the time to connect is for connections: %v", transport, res.Metrics)
		}
	}
}

func TestSIPServerThatIsAliveOrNot(t *testing.T) {
	for _, tc := range []struct {
		name, answer, says string
		works              bool
	}{
		{"wants a login first", "SIP/2.0 401 Unauthorized", "", true},
		{"knows no such user", "SIP/2.0 404 Not Found", "", true},
		{"is out of order", "SIP/2.0 503 Service Unavailable", "the phone server answers 503 Service Unavailable", false},
		{"declines everything", "SIP/2.0 603 Decline", "the phone server answers 603 Decline", false},
		{"says nothing but that it tries", "SIP/2.0 100 Trying", "no answer from the phone server at {at} over UDP (asked 1 times)", false},
		{"is no phone server", "HTTP/1.1 400 Bad Request", "no answer from the phone server at {at} over UDP (asked 1 times)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &phoneServer{t: t, answer: func(int, []byte) []string {
				return []string{tc.answer + "\nCall-ID: {id}\nCSeq: {seq}\n\n"}
			}}
			at := server.udp()
			res := runSIP(t, at, map[string]string{"count": "1"})
			if want := strings.ReplaceAll(tc.says, "{at}", at); res.Success != tc.works || res.Error != want {
				t.Fatalf("success %v, %q; want %v, %q", res.Success, res.Error, tc.works, want)
			}
		})
	}
}

func TestSIPLosesAnswers(t *testing.T) {
	server := &phoneServer{t: t, answer: func(asked int, _ []byte) []string {
		if asked == 2 {
			return nil
		}
		return []string{sipOK}
	}}
	res := runSIP(t, server.udp(), map[string]string{"count": "4"})
	if !res.Success || res.Metrics["loss.ratio"] != 0.25 || res.Metrics["packets.received"] != 3 {
		t.Fatalf("one of four answers got lost: %+v", res)
	}
}

func TestSIPNobodyListens(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := conn.LocalAddr().String()
	_ = conn.Close()
	if res := runSIP(t, at, nil); res.Success || res.Error != "nothing listens at "+at+" over UDP" || res.Metrics["loss.ratio"] != 1 {
		t.Fatalf("closed UDP port: %+v", res)
	}
	// The near end of a connection: nobody listens there, and as long as the
	// connection is open no other program can get the port and answer.
	far, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	near, err := net.Dial("tcp", far.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	if res := runSIP(t, near.LocalAddr().String(), map[string]string{"transport": "tcp"}); res.Success || !strings.Contains(res.Error, "refused") {
		t.Fatalf("closed TCP port: %+v", res)
	}
}

func TestSIPOverTLSChecksTheCertificate(t *testing.T) {
	// The certificate that Go's own test server uses: for 127.0.0.1, signed by itself.
	own := httptest.NewTLSServer(nil)
	t.Cleanup(own.Close)
	server := &phoneServer{t: t, answer: func(int, []byte) []string { return []string{sipOK} }}
	at := server.tcp(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: own.TLS.Certificates})

	res := runSIP(t, at, map[string]string{"transport": "tls"})
	if res.Success || !strings.Contains(res.Error, "certificate") || res.Attributes["probectl.tls.server.verified"] != "false" {
		t.Fatalf("a certificate from nowhere was taken: %+v", res)
	}

	dir := t.TempDir()
	SetCAFileDir(dir)
	t.Cleanup(func() { SetCAFileDir("") })
	trusted := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: own.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(dir, "own.pem"), trusted, 0o600); err != nil {
		t.Fatal(err)
	}
	res = runSIP(t, at, map[string]string{"transport": "tls", "ca_file": filepath.Join(dir, "own.pem")})
	if !res.Success || res.Attributes["probectl.tls.server.verified"] != "true" || res.Attributes["network.transport"] != "tcp" ||
		res.Metrics["sip.tls.ms"] <= 0 || res.Metrics["http.tls.cert_expiry_days"] <= 0 {
		t.Fatalf("over TLS: %+v", res)
	}
}

func TestSIPTargets(t *testing.T) {
	for _, tc := range []struct{ target, transport, host, port string }{
		{"pbx.example.com", "", "pbx.example.com", "5060"},
		{"pbx.example.com", "tcp", "pbx.example.com", "5060"},
		{"pbx.example.com", "TLS", "pbx.example.com", "5061"},
		{"pbx.example.com:5080", "udp", "pbx.example.com", "5080"},
		{"[2001:db8::5]", "udp", "2001:db8::5", "5060"},
		{"2001:db8::5", "tls", "2001:db8::5", "5061"},
		{"[2001:db8::5]:5080", "udp", "2001:db8::5", "5080"},
	} {
		built, err := NewSIP(Config{Target: tc.target, Params: map[string]string{"transport": tc.transport}})
		if err != nil {
			t.Fatalf("%s: %v", tc.target, err)
		}
		if c := built.(*sipCanary); c.host != tc.host || c.port != tc.port || c.target != tc.target {
			t.Fatalf("%s over %q = %s port %s", tc.target, tc.transport, c.host, c.port)
		}
	}
	for name, cfg := range map[string]Config{
		"no target":          {},
		"another transport":  {Target: "pbx.example.com", Params: map[string]string{"transport": "sctp"}},
		"a private address":  {Target: "10.0.0.5"},
		"a line in the name": {Target: "pbx.example.com\r\nX: y"},
		"a bad count":        {Target: "pbx.example.com", Params: map[string]string{"count": "0"}},
	} {
		if _, err := NewSIP(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestSIPStopsWithItsContext(t *testing.T) {
	server := &phoneServer{t: t, answer: func(int, []byte) []string { return nil }}
	c, err := NewSIP(Config{Target: server.udp(), Timeout: time.Minute, Params: map[string]string{AllowPrivateParam: "true"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	if res, err := c.Run(ctx); err != nil || res.Success || time.Since(began) > 10*time.Second {
		t.Fatalf("%v after %s: %+v", err, time.Since(began), res)
	}
}

// FuzzSIPAnswer: whatever a server sends, the parser returns an answer with a status and bounded,
// printable text, or an error.
func FuzzSIPAnswer(f *testing.F) {
	f.Add([]byte(strings.ReplaceAll(sipOK, "\n", "\r\n")))
	f.Add([]byte("\r\n\r\nSIP/2.0 100 Trying\r\nCSeq: 1 OPTIONS\r\n\r\n"))
	f.Add([]byte("SIP/2.0 999\r\n\r\n"))
	f.Add([]byte("SIP/2.0 200 OK\r\nCSeq: 1\r\nContent-Length: -5\r\n\r\n"))
	f.Fuzz(func(t *testing.T, packet []byte) {
		if len(packet) > maxSIPAnswer {
			packet = packet[:maxSIPAnswer]
		}
		answer, err := parseSIPAnswer(textproto.NewReader(bufio.NewReader(bytes.NewReader(packet))))
		if err != nil {
			return
		}
		if answer.status < 100 || answer.status > 699 || answer.length < 0 {
			t.Fatalf("%+v from %q", answer, packet)
		}
		for _, text := range []string{answer.reason, answer.server} {
			if len([]rune(text)) > maxSIPText || strings.ContainsAny(text, "\r\n\x00\x1b") {
				t.Fatalf("text %s", strconv.Quote(text))
			}
		}
		_ = fmt.Sprint(answer)
	})
}
