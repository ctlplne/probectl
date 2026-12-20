// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package dnstap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/encoding/protowire"
)

func controlFrame(kind uint32, types ...string) []byte {
	body := binary.BigEndian.AppendUint32(nil, kind)
	for _, t := range types {
		body = binary.BigEndian.AppendUint32(body, contentTypeField)
		body = binary.BigEndian.AppendUint32(body, uint32(len(t)))
		body = append(body, t...)
	}
	return captureControl(nil, body)
}

// responseFrame is one data frame: a client response with the given code,
// answered at at.
func responseFrame(t *testing.T, at time.Time, rcode int) []byte {
	t.Helper()
	var reply dns.Msg
	reply.SetQuestion("random-label.example.lab.", dns.TypeA)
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

func readControlReply(t *testing.T, conn io.Reader) uint32 {
	t.Helper()
	body, err := readControlFrame(conn, make([]byte, maxControl))
	if err != nil {
		t.Fatalf("listener reply: %v", err)
	}
	return controlKind(body)
}

// A resolver writing to a socket opens with READY and waits for ACCEPT, and
// after STOP waits for FINISH: the listener answers both.
func TestLiveStreamAnswersTheResolversHandshake(t *testing.T) {
	resolver, listener := net.Pipe()
	at := time.Date(2026, 12, 20, 9, 0, 30, 0, time.UTC)
	var got []ResolverObservation
	served := make(chan error, 1)
	go func() { served <- ServeStream(listener, func(o ResolverObservation) { got = append(got, o) }) }()
	write := func(b []byte) {
		if _, err := resolver.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	write(controlFrame(controlReady, "protobuf:other", contentType))
	if kind := readControlReply(t, resolver); kind != controlAccept {
		t.Fatalf("listener answered READY with %d, want ACCEPT", kind)
	}
	write(controlFrame(controlStart, contentType))
	write(responseFrame(t, at, dns.RcodeNameError))
	write(responseFrame(t, at, dns.RcodeSuccess))
	write(controlFrame(controlStop))
	if kind := readControlReply(t, resolver); kind != controlFinish {
		t.Fatalf("listener answered STOP with %d, want FINISH", kind)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Selected || got[0].ResponseCode != dns.RcodeNameError || !got[0].ObservedAt.Equal(at) {
		t.Fatalf("observations = %+v", got)
	}
}

// pipe reads a scripted stream and keeps what the listener writes back.
type pipe struct {
	io.Reader
	written bytes.Buffer
}

func (p *pipe) Write(b []byte) (int, error) { return p.written.Write(b) }

func TestLiveStreamReadsOneWayAndRefusesWhatItCannotRead(t *testing.T) {
	at := time.Date(2026, 12, 20, 9, 0, 30, 0, time.UTC)
	stream := append(controlFrame(controlStart), responseFrame(t, at, dns.RcodeSuccess)...)
	conn := &pipe{Reader: bytes.NewReader(append(stream, controlFrame(controlStop)...))}
	count := 0
	if err := ServeStream(conn, func(ResolverObservation) { count++ }); err != nil || count != 1 || conn.written.Len() != 0 {
		t.Fatalf("one-way stream: err %v, frames %d, wrote %d bytes", err, count, conn.written.Len())
	}
	// A writer offering only another content type is refused and not accepted.
	other := &pipe{Reader: bytes.NewReader(controlFrame(controlReady, "protobuf:other"))}
	if err := ServeStream(other, func(ResolverObservation) {}); !errors.Is(err, ErrInvalidFrame) || other.written.Len() != 0 {
		t.Fatalf("foreign content type: %v, wrote %d bytes", err, other.written.Len())
	}
	// An oversized data frame ends the stream.
	huge := append(controlFrame(controlStart), binary.BigEndian.AppendUint32(nil, maxData+1)...)
	if err := ServeStream(&pipe{Reader: bytes.NewReader(huge)}, func(ResolverObservation) {}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("oversized frame: %v", err)
	}
	// A stream cut short (a resolver restarting) keeps what it sent.
	count = 0
	if err := ServeStream(&pipe{Reader: bytes.NewReader(stream)}, func(ResolverObservation) { count++ }); !errors.Is(err, ErrStreamEnded) || count != 1 {
		t.Fatalf("cut stream: %v, %d frames", err, count)
	}
}

func observe(r *LiveReducer, at time.Time, n int, rcode int) {
	for range n {
		r.Observe(ResolverObservation{Selected: true, ObservedAt: at, ResponseCode: uint16(rcode)}, at)
	}
}

func TestLiveMinutesArePublishedOnceTheyEndAndOnlyIfObserved(t *testing.T) {
	base := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	r := NewLiveReducer(5 * time.Second)
	r.StreamOpened(base.Add(10 * time.Second))
	observe(r, base.Add(20*time.Second), 120, dns.RcodeSuccess)
	observe(r, base.Add(30*time.Second), 80, dns.RcodeNameError)
	r.Observe(ResolverObservation{}, base.Add(31*time.Second)) // a query frame
	if out := r.Close(base.Add(64 * time.Second)); out != nil {
		t.Fatalf("a minute was published inside its grace: %+v", out)
	}
	out := r.Close(base.Add(65 * time.Second))
	if len(out) != 1 || len(out[0].Intervals) != 1 || out[0].Frames != 201 || out[0].Selected != 200 {
		t.Fatalf("first minute = %+v", out)
	}
	if got := out[0].Intervals[0]; got.Responses != 200 || got.NameErrors != 80 || !got.From.Equal(base) {
		t.Fatalf("first minute counts = %+v", got)
	}
	// A quiet minute with the stream connected is published, as zero, joined
	// to the next; a frame for a published minute counts as outside.
	observe(r, base.Add(2*time.Minute+5*time.Second), 3, dns.RcodeServerFailure)
	r.Observe(ResolverObservation{Selected: true, ObservedAt: base.Add(10 * time.Second)}, base.Add(2*time.Minute+6*time.Second))
	out = r.Close(base.Add(3*time.Minute + 5*time.Second))
	if len(out) != 1 || len(out[0].Intervals) != 2 || out[0].Intervals[0].Responses != 0 ||
		out[0].Intervals[1].ServerFailure != 3 || out[0].Outside != 1 || out[0].Validate(base.Add(time.Hour)) != nil {
		t.Fatalf("quiet and busy minutes = %+v", out)
	}
	// With no stream connected and no frame, a minute is not observed: the
	// next observed minute starts a new run.
	r.StreamClosed(base.Add(3*time.Minute + 6*time.Second))
	r.Close(base.Add(4*time.Minute + 5*time.Second))
	r.StreamOpened(base.Add(5*time.Minute + 1*time.Second))
	observe(r, base.Add(5*time.Minute+2*time.Second), 1, dns.RcodeSuccess)
	out = r.Close(base.Add(6*time.Minute + 5*time.Second))
	if len(out) != 1 || !out[0].Intervals[0].From.Equal(base.Add(5*time.Minute)) {
		t.Fatalf("after a gap = %+v", out)
	}
	for _, c := range out {
		if err := c.Validate(base.Add(time.Hour)); err != nil {
			t.Fatalf("published capture is not valid evidence: %v", err)
		}
	}
}

// A flood above what one interval says is published at that ceiling with its
// counts scaled alike: each stays a lower bound and the shares hold.
func TestAFloodIsMeasuredAtTheCeilingWithItsSharesKept(t *testing.T) {
	m := liveMinute{frames: 6_000_000, responses: 3_000_000, nameErrors: 2_000_000, serverFailures: 300_000}
	start := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	got, frames := m.publish(start)
	if got.Responses != MaximumCaptureFrames || got.NameErrors != 699_050 || got.ServerFailure != 104_857 || frames != MaximumCaptureFrames {
		t.Fatalf("flood = %+v, frames %d", got, frames)
	}
	r := NewLiveReducer(time.Second)
	r.minutes[start], r.minutes[start.Add(time.Minute)] = &m, &liveMinute{frames: 10, responses: 10}
	out := r.Close(start.Add(3 * time.Minute))
	if len(out) != 2 {
		t.Fatalf("a ceiling minute shared a capture past the frame limit: %+v", out)
	}
	for _, c := range out {
		if err := c.Validate(start.Add(time.Hour)); err != nil {
			t.Fatalf("flood capture is not valid evidence: %v", err)
		}
	}
	p := DefaultPressureRule()
	if findings, _ := AssessResolverPressure(p, out[0].Intervals[0], ResolverIntervalCounts{
		From: start.Add(time.Minute), To: start.Add(2 * time.Minute), Responses: 1000, NameErrors: 700}); len(findings) != 1 {
		t.Fatalf("the measured flood did not read as pressure: %+v", findings)
	}
}
