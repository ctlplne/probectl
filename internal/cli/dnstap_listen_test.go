// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ctlplne/probectl/internal/threat/dnstap"
)

// shortSocketDir keeps unix socket paths under the 104-byte limit macOS sets.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "dt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func fstrmControl(kind uint32, withType bool) []byte {
	body := binary.BigEndian.AppendUint32(nil, kind)
	if withType {
		const ct = "protobuf:dnstap.Dnstap"
		body = binary.BigEndian.AppendUint32(body, 1)
		body = binary.BigEndian.AppendUint32(body, uint32(len(ct)))
		body = append(body, ct...)
	}
	frame := binary.BigEndian.AppendUint32(nil, 0)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(body)))
	return append(frame, body...)
}

func dnstapResponse(t *testing.T, at time.Time, rcode int) []byte {
	t.Helper()
	var reply dns.Msg
	reply.SetQuestion("x.example.lab.", dns.TypeA)
	reply.Response, reply.Rcode = true, rcode
	wire, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	event := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 6)
	event = protowire.AppendVarint(protowire.AppendTag(event, 12, protowire.VarintType), uint64(at.Unix()))
	event = protowire.AppendFixed32(protowire.AppendTag(event, 13, protowire.Fixed32Type), uint32(at.Nanosecond()))
	event = protowire.AppendBytes(protowire.AppendTag(event, 14, protowire.BytesType), wire)
	body := protowire.AppendBytes(protowire.AppendTag(nil, 14, protowire.BytesType), event)
	body = protowire.AppendVarint(protowire.AppendTag(body, 15, protowire.VarintType), 1)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// A resolver connects, sends a minute that has already ended and stops; the
// listener publishes that minute with exactly what was sent.
func TestDNSTapListenPublishesTheResolversMinutes(t *testing.T) {
	socket := filepath.Join(shortSocketDir(t), "d.sock")
	var mu sync.Mutex
	var sent []dnstap.ClosedCapture
	send := func(_ context.Context, c dnstap.ClosedCapture) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, c)
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveDNSTapLive(ctx, dnstapListenOptions{socket: socket, grace: time.Second}, send, io.Discard)
	}()
	var conn net.Conn
	for range 50 {
		var err error
		if conn, err = net.Dial("unix", socket); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("listener never opened its socket")
	}
	at := time.Now().UTC().Truncate(time.Minute).Add(-2*time.Minute + 15*time.Second)
	reply := make([]byte, 64)
	stream := [][]byte{fstrmControl(4, true)}
	if _, err := conn.Write(stream[0]); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(reply); err != nil || n < 12 || binary.BigEndian.Uint32(reply[8:12]) != 1 {
		t.Fatalf("listener did not ACCEPT: %x, %v", reply[:n], err)
	}
	var rest bytes.Buffer
	rest.Write(fstrmControl(2, true))
	rest.Write(dnstapResponse(t, at, dns.RcodeNameError))
	rest.Write(dnstapResponse(t, at, dns.RcodeNameError))
	rest.Write(dnstapResponse(t, at, dns.RcodeSuccess))
	rest.Write(fstrmControl(3, false))
	if _, err := conn.Write(rest.Bytes()); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(reply); err != nil || n < 12 || binary.BigEndian.Uint32(reply[8:12]) != 5 {
		t.Fatalf("listener did not FINISH: %x, %v", reply[:n], err)
	}
	_ = conn.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || len(sent[0].Intervals) != 1 {
		t.Fatalf("published = %+v", sent)
	}
	if got := sent[0].Intervals[0]; got.Responses != 3 || got.NameErrors != 2 || !got.From.Equal(at.Truncate(time.Minute)) {
		t.Fatalf("published minute = %+v", got)
	}
}

func TestDNSTapListenOnlyReplacesAStaleSocket(t *testing.T) {
	dir := shortSocketDir(t)
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenDNSTapSocket(file); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("a regular file was replaced: %v", err)
	}
	live := filepath.Join(dir, "l.sock")
	ln, err := listenDNSTapSocket(live)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if info, _ := os.Stat(live); info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %v", info.Mode().Perm())
	}
	if _, err := listenDNSTapSocket(live); err == nil || !strings.Contains(err.Error(), "already serves") {
		t.Fatalf("a live listener's socket was taken over: %v", err)
	}
	stale := filepath.Join(dir, "s.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	_ = old.Close()
	replaced, err := listenDNSTapSocket(stale)
	if err != nil {
		t.Fatalf("a stale socket was not replaced: %v", err)
	}
	_ = replaced.Close()
}

func TestDNSTapQueueRetriesUnchangedAndDropsOnlyRefusals(t *testing.T) {
	minute := func(n int) dnstap.ClosedCapture {
		from := time.Date(2026, 12, 20, 9, n, 0, 0, time.UTC)
		return dnstap.ClosedCapture{Intervals: []dnstap.ResolverIntervalCounts{{From: from, To: from.Add(time.Minute)}}}
	}
	var calls []time.Time
	failures := []error{errors.New("unreachable"), nil, status.Error(codes.AlreadyExists, "held"), nil}
	q := &dnstapQueue[dnstap.ClosedCapture]{log: io.Discard, what: "capture", send: func(_ context.Context, c dnstap.ClosedCapture) error {
		calls = append(calls, c.Intervals[0].From)
		err := failures[0]
		failures = failures[1:]
		return err
	}}
	q.add([]dnstap.ClosedCapture{minute(0), minute(1), minute(2)})
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	q.deliver(context.Background(), now)
	if len(calls) != 1 || len(q.pending) != 3 {
		t.Fatalf("after a failure: calls %v, pending %d", calls, len(q.pending))
	}
	q.deliver(context.Background(), now.Add(time.Second)) // still backing off
	if len(calls) != 1 {
		t.Fatal("retried before its backoff")
	}
	q.deliver(context.Background(), now.Add(time.Minute))
	// The same minute is retried first; the held one is dropped; all go.
	if len(calls) != 4 || !calls[1].Equal(calls[0]) || len(q.pending) != 0 {
		t.Fatalf("calls %v, pending %d", calls, len(q.pending))
	}
	for i := range dnstapQueueLimit + 5 {
		q.add([]dnstap.ClosedCapture{minute(i % 60)})
	}
	if len(q.pending) != dnstapQueueLimit {
		t.Fatalf("queue grew past its bound: %d", len(q.pending))
	}
}

func TestDNSTapListenNeedsAnIdentityUnlessItOnlyPrints(t *testing.T) {
	var stderr bytes.Buffer
	if code := cmdDNSTap([]string{"listen", "--socket", "/tmp/x.sock", "--source", "r1"}, io.Discard, &stderr); code != 2 {
		t.Fatalf("listen without an identity exited %d", code)
	}
	if code := cmdDNSTap([]string{"listen", "-h"}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("listen -h exited %d", code)
	}
	if code := cmdDNSTap([]string{"listen", "--socket", "/tmp/x.sock", "--source", "bad source", "--print"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("an invalid source was accepted: %d", code)
	}
}

// dnstapClientResponse is dnstapResponse for name, with the client's address
// in the query_address field resolvers set.
func dnstapClientResponse(t *testing.T, at time.Time, client net.IP, name string) []byte {
	t.Helper()
	var reply dns.Msg
	reply.SetQuestion(dns.Fqdn(name), dns.TypeA)
	reply.Response, reply.Rcode = true, dns.RcodeNameError
	wire, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	event := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 6)
	event = protowire.AppendBytes(protowire.AppendTag(event, 4, protowire.BytesType), client.To4())
	event = protowire.AppendVarint(protowire.AppendTag(event, 12, protowire.VarintType), uint64(at.Unix()))
	event = protowire.AppendFixed32(protowire.AppendTag(event, 13, protowire.Fixed32Type), uint32(at.Nanosecond()))
	event = protowire.AppendBytes(protowire.AppendTag(event, 14, protowire.BytesType), wire)
	body := protowire.AppendBytes(protowire.AppendTag(nil, 14, protowire.BytesType), event)
	body = protowire.AppendVarint(protowire.AppendTag(body, 15, protowire.VarintType), 1)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// FX-48 (F37): with --lookups the listener also publishes each minute's
// client lookups, reduced on this host to the client's address, the
// registered domain and the raw name's features; the counters are published
// as before. The printed receipt line carries counts only.
func TestDNSTapListenPublishesReducedLookupsWhenAsked(t *testing.T) {
	socket := filepath.Join(shortSocketDir(t), "d.sock")
	var mu sync.Mutex
	var captures []dnstap.ClosedCapture
	var minutes []dnstap.LookupMinute
	o := dnstapListenOptions{socket: socket, grace: time.Second, sendLookups: func(_ context.Context, m dnstap.LookupMinute) error {
		mu.Lock()
		defer mu.Unlock()
		minutes = append(minutes, m)
		return nil
	}}
	send := func(_ context.Context, c dnstap.ClosedCapture) error {
		mu.Lock()
		defer mu.Unlock()
		captures = append(captures, c)
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveDNSTapLive(ctx, o, send, io.Discard) }()
	var conn net.Conn
	for range 50 {
		var err error
		if conn, err = net.Dial("unix", socket); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("listener never opened its socket")
	}
	at := time.Now().UTC().Truncate(time.Minute).Add(-2*time.Minute + 15*time.Second)
	var stream bytes.Buffer
	stream.Write(fstrmControl(2, true))
	for i := range 3 {
		stream.Write(dnstapClientResponse(t, at, net.IPv4(10, 0, 0, 9), fmt.Sprintf("k%dq7zv.rendezvous.example.lab", i)))
	}
	stream.Write(fstrmControl(3, false))
	if _, err := conn.Write(stream.Bytes()); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(captures) != 1 || captures[0].Intervals[0].Responses != 3 {
		t.Fatalf("counters = %+v", captures)
	}
	if len(minutes) != 1 || len(minutes[0].Lookups) != 3 || !minutes[0].From.Equal(at.Truncate(time.Minute)) {
		t.Fatalf("lookup minutes = %+v", minutes)
	}
	for _, l := range minutes[0].Lookups {
		if l.Client.String() != "10.0.0.9" || l.Domain != "example.lab" || l.Features.FirstLabelLength != 6 || len(l.Features.NameToken) != 8 {
			t.Fatalf("lookup = %+v", l)
		}
	}
	var printed bytes.Buffer
	_, lookups, closeSender, err := dnstapSender(dnstapListenOptions{print: true, lookups: true}, &printed)
	if err != nil || lookups == nil {
		t.Fatalf("print sender: %v", err)
	}
	defer closeSender()
	if err := lookups(context.Background(), minutes[0]); err != nil {
		t.Fatal(err)
	}
	if line := printed.String(); !strings.Contains(line, `"lookups":3`) || strings.Contains(line, "example") || strings.Contains(line, "10.0.0.9") {
		t.Fatalf("printed lookup line = %s", line)
	}
}
