// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package l7

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"
)

func TestHTTP1RejectsOverflowAndMalformedContentLength(t *testing.T) {
	for _, value := range []string{
		strconv.Itoa(math.MaxInt),
		strconv.Itoa(math.MaxInt - 16),
		"+1", "-1", "1, 1", "not-a-number",
	} {
		t.Run(value, func(t *testing.T) {
			p := newHTTP1Parser()
			bad := "GET /bad HTTP/1.1\r\nContent-Length: " + value + "\r\n\r\n"
			p.OnData(DataEvent{Kind: Request, Time: time.Unix(1, 0), Payload: []byte(bad)})
			if len(p.reqBuf) != 0 || len(p.pending) != 0 {
				t.Fatalf("malformed message retained bytes or request: buf=%d pending=%d", len(p.reqBuf), len(p.pending))
			}
			p.OnData(DataEvent{Kind: Request, Time: time.Unix(2, 0), Payload: []byte("GET /ok HTTP/1.1\r\nContent-Length: 0\r\n\r\n")})
			calls := p.OnData(DataEvent{Kind: Response, Time: time.Unix(3, 0), Payload: []byte("HTTP/1.1 204 No Content\r\n\r\n")})
			if len(calls) != 1 || calls[0].Resource != "/ok" {
				t.Fatalf("parser did not resume after malformed frame: %+v", calls)
			}
		})
	}
	for _, raw := range []string{
		"GET /bad HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxy",
		"GET /bad HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
	} {
		p := newHTTP1Parser()
		p.OnData(DataEvent{Kind: Request, Payload: []byte(raw)})
		if len(p.reqBuf) != 0 || len(p.pending) != 0 {
			t.Fatalf("duplicate Content-Length retained state: buf=%d pending=%d", len(p.reqBuf), len(p.pending))
		}
	}
}

func TestHTTP1AcceptsBodyAtBufferLimit(t *testing.T) {
	length := l7MaxBufBytes
	var header string
	for {
		header = fmt.Sprintf("POST /edge HTTP/1.1\r\nContent-Length: %d\r\n\r\n", length)
		next := l7MaxBufBytes - len(header)
		if next == length {
			break
		}
		length = next
	}
	frame := append([]byte(header), bytes.Repeat([]byte{'x'}, length)...)
	if len(frame) != l7MaxBufBytes {
		t.Fatalf("boundary fixture has %d bytes", len(frame))
	}
	msg, rest, ok := scanHTTP1Message(frame)
	if !ok || len(msg) != l7MaxBufBytes || len(rest) != 0 {
		t.Fatalf("valid message at buffer limit rejected: ok=%v msg=%d rest=%d", ok, len(msg), len(rest))
	}
	oversized := []byte(fmt.Sprintf("POST /edge HTTP/1.1\r\nContent-Length: %d\r\n\r\n", length+1))
	if _, rest, ok := scanHTTP1Message(oversized); ok || rest != nil {
		t.Fatal("message beyond the buffer limit was not rejected as malformed")
	}
}

func TestHTTP1MethodPathStatusLatency(t *testing.T) {
	p := newHTTP1Parser()
	t0 := time.Unix(100, 0)
	// The query string is dropped from the emitted Resource (ING-16); the path
	// survives. See TestHTTP1StripsQueryStringSecrets for the secret-leak guard.
	req := "GET /api/v1/users?id=7 HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"
	resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"

	if c := p.OnData(DataEvent{Kind: Request, Time: t0, Payload: []byte(req)}); len(c) != 0 {
		t.Fatalf("request alone emitted %d calls, want 0", len(c))
	}
	calls := p.OnData(DataEvent{Kind: Response, Time: t0.Add(15 * time.Millisecond), Payload: []byte(resp)})
	if len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	c := calls[0]
	if c.Protocol != ProtoHTTP1 || c.Method != "GET" || c.Resource != "/api/v1/users" || c.Status != "200" || c.Error {
		t.Errorf("call = %+v", c)
	}
	if c.Latency != 15*time.Millisecond {
		t.Errorf("latency = %v, want 15ms", c.Latency)
	}
}

func TestHTTP1PipeliningAndErrorStatus(t *testing.T) {
	p := newHTTP1Parser()
	t0 := time.Unix(0, 0)
	p.OnData(DataEvent{Kind: Request, Time: t0, Payload: []byte(
		"GET /a HTTP/1.1\r\nContent-Length: 0\r\n\r\nPOST /b HTTP/1.1\r\nContent-Length: 3\r\n\r\nxyz")})
	calls := p.OnData(DataEvent{Kind: Response, Time: t0, Payload: []byte(
		"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\nHTTP/1.1 500 err\r\nContent-Length: 0\r\n\r\n")})
	if len(calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(calls))
	}
	if calls[0].Method != "GET" || calls[0].Resource != "/a" || calls[0].Status != "204" || calls[0].Error {
		t.Errorf("c0 = %+v", calls[0])
	}
	if calls[1].Method != "POST" || calls[1].Resource != "/b" || calls[1].Status != "500" || !calls[1].Error {
		t.Errorf("c1 = %+v", calls[1])
	}
}

func TestHTTP1IncrementalChunks(t *testing.T) {
	p := newHTTP1Parser()
	p.OnData(DataEvent{Kind: Request, Time: time.Unix(1, 0), Payload: []byte("GET /x HTTP/1.1\r\nHo")})
	if c := p.OnData(DataEvent{Kind: Request, Time: time.Unix(1, 0), Payload: []byte("st: y\r\nContent-Length: 0\r\n\r\n")}); len(c) != 0 {
		t.Fatalf("split request emitted %d calls, want 0", len(c))
	}
	calls := p.OnData(DataEvent{Kind: Response, Time: time.Unix(2, 0), Payload: []byte("HTTP/1.1 301 Moved\r\nContent-Length: 0\r\n\r\n")})
	if len(calls) != 1 || calls[0].Resource != "/x" || calls[0].Status != "301" {
		t.Errorf("calls = %+v", calls)
	}
}

func TestDetect(t *testing.T) {
	cases := []struct {
		head string
		port uint32
		want string
	}{
		{"GET / HTTP/1.1\r\n", 80, ProtoHTTP1},
		{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 443, ProtoHTTP2},
		{"", 53, ProtoDNS},
		{"", 9092, ProtoKafka},
		{"\x00\x00", 12345, ProtoUnknown},
	}
	for _, c := range cases {
		if got := Detect([]byte(c.head), c.port); got != c.want {
			t.Errorf("Detect(%q, %d) = %q, want %q", c.head, c.port, got, c.want)
		}
	}
}
