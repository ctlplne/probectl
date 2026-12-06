// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/crypto"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
)

func TestStreamResultsRefusesAckWhenMemoryPublishDropped(t *testing.T) {
	ctx := contextWithAgentIdentity(t, "tenant-a", "agent-a")
	payload, err := proto.Marshal(&resultv1.Result{
		CanaryType:        "icmp",
		ServerAddress:     "192.0.2.10",
		StartTimeUnixNano: 1,
		DurationNano:      int64(time.Millisecond),
		Success:           true,
	})
	if err != nil {
		t.Fatal(err)
	}

	stream := &streamResultsTestStream{
		ctx:  ctx,
		reqs: []*agentv1.StreamResultsRequest{{Payload: payload}},
	}
	svc := &service{
		bus: dropPublishBus{},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	err = svc.StreamResults(stream)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("StreamResults error = %v, want Unavailable", err)
	}
	if stream.ack != nil {
		t.Fatalf("StreamResults sent ACK after dropped memory publish: %+v", stream.ack)
	}
}

func TestEndpointStreamRejectsInvalidFrames(t *testing.T) {
	ctx := contextWithAgentIdentity(t, "tenant-a", "agent-a")
	for _, result := range []*resultv1.Result{
		{CanaryType: "icmp", StartTimeUnixNano: 1},
		{CanaryType: "endpoint.unregistered", StartTimeUnixNano: 1},
		{CanaryType: "endpoint.attribution"},
		{CanaryType: "endpoint.attribution", StartTimeUnixNano: 1,
			Attributes: map[string]string{"browser.screenshot.key": "artifact"}},
	} {
		payload, err := proto.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		capture := &captureFlushBus{}
		svc := &service{bus: capture, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		frame := &agentv1.StreamResultsRequest{Type: EndpointResultsCapability, Payload: payload}
		if err := svc.ingest(ctx, crypto.SPIFFEID{TenantID: "tenant-a", AgentID: "agent-a"}, frame); !errors.Is(err, errInvalidEndpointResult) {
			t.Fatalf("endpoint payload validation returned %v", err)
		}
		stream := &streamResultsTestStream{ctx: ctx, reqs: []*agentv1.StreamResultsRequest{frame}}
		if err := svc.StreamResults(stream); status.Code(err) != codes.InvalidArgument ||
			stream.ack != nil || capture.topic != "" {
			t.Fatalf("unnegotiated endpoint frame reached the broker or was acknowledged: %v", err)
		}
	}
}

func TestStreamResultsRestampsPayloadIdentityFromMTLS(t *testing.T) {
	ctx := contextWithAgentIdentity(t, "tenant-a", "agent-a")
	payload, err := proto.Marshal(&resultv1.Result{
		TenantId:          "tenant-b",
		AgentId:           "evil-agent",
		CanaryType:        "icmp",
		ServerAddress:     "192.0.2.20",
		StartTimeUnixNano: 1,
		DurationNano:      int64(time.Millisecond),
		Success:           true,
	})
	if err != nil {
		t.Fatal(err)
	}

	capture := &captureFlushBus{}
	stream := &streamResultsTestStream{
		ctx:  ctx,
		reqs: []*agentv1.StreamResultsRequest{{Payload: payload}},
		onSendAndClose: func() error {
			if !capture.flushed {
				return errors.New("ack sent before the bus durability barrier")
			}
			return nil
		},
	}
	svc := &service{
		bus: capture,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	if err := svc.StreamResults(stream); err != nil {
		t.Fatalf("StreamResults: %v", err)
	}
	if stream.ack == nil || stream.ack.GetAccepted() != 1 {
		t.Fatalf("StreamResults ack = %+v, want accepted=1", stream.ack)
	}
	if !capture.flushed {
		t.Fatal("StreamResults acked before exercising the bus durability barrier")
	}
	if capture.topic != bus.NetworkResultsTopic {
		t.Fatalf("topic = %q, want %q", capture.topic, bus.NetworkResultsTopic)
	}
	if got, want := string(capture.key), string(bus.TenantKey("tenant-a", "agent-a")); got != want {
		t.Fatalf("bus key = %q, want authoritative tenant/agent key %q", got, want)
	}

	var published resultv1.Result
	if err := proto.Unmarshal(capture.value, &published); err != nil {
		t.Fatal(err)
	}
	if published.GetTenantId() != "tenant-a" || published.GetAgentId() != "agent-a" {
		t.Fatalf("published identity = %s/%s, want tenant-a/agent-a", published.GetTenantId(), published.GetAgentId())
	}
	if published.GetResultId() == "" {
		t.Fatal("published result_id is empty; older-agent payloads must be deterministically stamped after identity rewrite")
	}
}

func TestStreamResultsRefusesAckWhenFlushFails(t *testing.T) {
	ctx := contextWithAgentIdentity(t, "tenant-a", "agent-a")
	payload, err := proto.Marshal(&resultv1.Result{
		CanaryType:        "icmp",
		ServerAddress:     "192.0.2.30",
		StartTimeUnixNano: 1,
		DurationNano:      int64(time.Millisecond),
		Success:           true,
	})
	if err != nil {
		t.Fatal(err)
	}

	capture := &captureFlushBus{flushErr: errors.New("broker flush failed")}
	stream := &streamResultsTestStream{
		ctx:  ctx,
		reqs: []*agentv1.StreamResultsRequest{{Payload: payload}},
	}
	svc := &service{
		bus: capture,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	err = svc.StreamResults(stream)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("StreamResults error = %v, want Unavailable", err)
	}
	if stream.ack != nil {
		t.Fatalf("StreamResults sent ACK after failed broker flush: %+v", stream.ack)
	}
	if !capture.flushed {
		t.Fatal("StreamResults returned before exercising the bus durability barrier")
	}
}

type dropPublishBus struct{}

func (dropPublishBus) Publish(context.Context, string, []byte, []byte) error {
	return bus.ErrMemoryDropped
}
func (dropPublishBus) Subscribe(context.Context, string, string, bus.Handler) error { return nil }
func (dropPublishBus) Close() error                                                 { return nil }

type captureFlushBus struct {
	topic    string
	key      []byte
	value    []byte
	flushed  bool
	flushErr error
}

func (b *captureFlushBus) Publish(_ context.Context, topic string, key, value []byte) error {
	b.topic = topic
	b.key = append([]byte(nil), key...)
	b.value = append([]byte(nil), value...)
	return nil
}

func (b *captureFlushBus) Subscribe(context.Context, string, string, bus.Handler) error { return nil }
func (b *captureFlushBus) Close() error                                                 { return nil }
func (b *captureFlushBus) Flush(context.Context) error {
	b.flushed = true
	return b.flushErr
}

type streamResultsTestStream struct {
	grpc.ServerStream
	ctx            context.Context
	reqs           []*agentv1.StreamResultsRequest
	ack            *agentv1.StreamResultsResponse
	onRecv         func()
	onSendAndClose func() error
}

func (s *streamResultsTestStream) Context() context.Context { return s.ctx }

func (s *streamResultsTestStream) Recv() (*agentv1.StreamResultsRequest, error) {
	if len(s.reqs) == 0 {
		return nil, io.EOF
	}
	req := s.reqs[0]
	s.reqs = s.reqs[1:]
	if s.onRecv != nil {
		s.onRecv()
	}
	return req, nil
}

func (s *streamResultsTestStream) SendAndClose(resp *agentv1.StreamResultsResponse) error {
	if s.onSendAndClose != nil {
		if err := s.onSendAndClose(); err != nil {
			return err
		}
	}
	s.ack = resp
	return nil
}

func contextWithAgentIdentity(t *testing.T, tenantID, agentID string) context.Context {
	t.Helper()
	ca, err := crypto.GenerateCA("transport-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.IssueClientCert(agentID, crypto.AgentSPIFFEID(tenantID, agentID), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf := leafFromPEM(t, certPEM)
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}},
	})
}
