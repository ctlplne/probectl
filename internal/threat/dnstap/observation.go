// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package dnstap

import (
	"errors"
	"math"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	envelopeMessage = 14
	envelopeType    = 15
	eventKind       = 1
	queryAddress    = 4
	responseSeconds = 12
	responseNanos   = 13
	responseWire    = 14
	messageEnvelope = 1
	clientResponse  = 6
)

var ErrInvalidObservation = errors.New("dnstap: invalid resolver observation")

// ResolverObservation carries no DNS name, address, wire payload, label or
// tenant selector. Only resolver-to-client responses populate the counters.
type ResolverObservation struct {
	Selected     bool
	ObservedAt   time.Time
	ResponseCode uint16
	QuestionType uint16
	Truncated    bool
}

type wireField struct {
	number protowire.Number
	kind   protowire.Type
	value  []byte
}

func popField(raw []byte) (wireField, []byte, bool) {
	number, kind, tagSize := protowire.ConsumeTag(raw)
	if tagSize < 0 || kind == protowire.StartGroupType || kind == protowire.EndGroupType {
		return wireField{}, nil, false
	}
	raw = raw[tagSize:]
	valueSize := protowire.ConsumeFieldValue(number, kind, raw)
	if valueSize < 0 {
		return wireField{}, nil, false
	}
	return wireField{number, kind, raw[:valueSize]}, raw[valueSize:], true
}

func decodeResolverObservation(raw []byte) (ResolverObservation, error) {
	out, _, err := decodeResolverFrame(raw)
	return out, err
}

// clientQuestion is what a selected client response carried for the lookup
// detectors: the client's address and the question name. It exists only on
// the resolver host, for the frame being reduced (reduceLookup).
type clientQuestion struct {
	client []byte
	name   string
}

func decodeResolverFrame(raw []byte) (ResolverObservation, clientQuestion, error) {
	var out ResolverObservation
	var none clientQuestion
	var message []byte
	var typeSeen bool
	for len(raw) > 0 {
		field, rest, ok := popField(raw)
		if !ok {
			return out, none, ErrInvalidObservation
		}
		raw = rest
		switch field.number {
		case envelopeMessage:
			if field.kind != protowire.BytesType || message != nil {
				return out, none, ErrInvalidObservation
			}
			message, _ = protowire.ConsumeBytes(field.value)
			if len(message) == 0 {
				return out, none, ErrInvalidObservation
			}
		case envelopeType:
			kind, _ := protowire.ConsumeVarint(field.value)
			if field.kind != protowire.VarintType || typeSeen || kind != messageEnvelope {
				return out, none, ErrInvalidObservation
			}
			typeSeen = true
		}
	}
	if !typeSeen || message == nil {
		return out, none, ErrInvalidObservation
	}
	return decodeClientFields(message)
}

type clientFields struct {
	seen          uint16
	kind, seconds uint64
	nanos         uint32
	payload       []byte
	client        []byte
}

func decodeClientFields(raw []byte) (ResolverObservation, clientQuestion, error) {
	var empty ResolverObservation
	var none clientQuestion
	var event clientFields
	for len(raw) > 0 {
		field, rest, ok := popField(raw)
		if !ok || !event.record(field) {
			return empty, none, ErrInvalidObservation
		}
		raw = rest
	}
	if event.kind == 0 {
		return empty, none, ErrInvalidObservation
	}
	if event.kind != clientResponse {
		return empty, none, nil
	}
	return event.reduced()
}

func (e *clientFields) record(field wireField) bool {
	if field.number == queryAddress {
		// Kept leniently, as before: only the lookup path reads it, and a
		// malformed address leaves that lookup out, never the frame.
		if field.kind == protowire.BytesType {
			e.client, _ = protowire.ConsumeBytes(field.value)
		}
		return true
	}
	switch field.number {
	case eventKind, responseSeconds, responseNanos, responseWire:
		bit := uint16(1) << field.number
		if e.seen&bit != 0 {
			return false
		}
		e.seen |= bit
	default:
		return true
	}
	switch field.number {
	case eventKind:
		e.kind, _ = protowire.ConsumeVarint(field.value)
		return field.kind == protowire.VarintType
	case responseSeconds:
		e.seconds, _ = protowire.ConsumeVarint(field.value)
		return field.kind == protowire.VarintType
	case responseNanos:
		e.nanos, _ = protowire.ConsumeFixed32(field.value)
		return field.kind == protowire.Fixed32Type
	case responseWire:
		e.payload, _ = protowire.ConsumeBytes(field.value)
		return field.kind == protowire.BytesType
	default:
		return false
	}
}

func (e clientFields) reduced() (ResolverObservation, clientQuestion, error) {
	var out ResolverObservation
	var none clientQuestion
	if e.seconds == 0 || e.seconds > math.MaxInt64/1_000_000_000 || e.nanos >= 1_000_000_000 ||
		e.seen&(1<<responseNanos) == 0 || len(e.payload) > 65535 || len(e.payload) < 12 {
		return out, none, ErrInvalidObservation
	}
	at := time.Unix(int64(e.seconds), int64(e.nanos)).UTC()
	if at.UnixNano() <= 0 || !time.Unix(0, at.UnixNano()).Equal(at) {
		return out, none, ErrInvalidObservation
	}
	var wire dns.Msg
	if err := wire.Unpack(e.payload); err != nil || !wire.Response || wire.Rcode < 0 || wire.Rcode > 4095 {
		return out, none, ErrInvalidObservation
	}
	out = ResolverObservation{Selected: true, ObservedAt: at, ResponseCode: uint16(wire.Rcode), Truncated: wire.Truncated}
	question := clientQuestion{client: e.client}
	if len(wire.Question) == 1 {
		out.QuestionType = wire.Question[0].Qtype
		question.name = wire.Question[0].Name
	}
	return out, question, nil
}
